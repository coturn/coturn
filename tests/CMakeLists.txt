include(FetchContent)

FetchContent_Declare(
    Unity
    GIT_REPOSITORY https://github.com/ThrowTheSwitch/Unity.git
    GIT_TAG        v2.6.0
)
FetchContent_MakeAvailable(Unity)

function(coturn_add_test name)
    add_executable(${name} ${name}.c ${ARGN})
    target_include_directories(${name} PRIVATE ../src/apps/relay)
    target_link_libraries(${name} PRIVATE turnclient unity)
    add_test(NAME ${name} COMMAND ${name})
    list(APPEND COTURN_TEST_TARGETS ${name})
    set(COTURN_TEST_TARGETS ${COTURN_TEST_TARGETS} PARENT_SCOPE)
endfunction()

if(TARGET test_admin_realm)
    target_link_libraries(test_admin_realm PRIVATE unity)
    add_test(NAME test_admin_realm COMMAND test_admin_realm)
    list(APPEND COTURN_TEST_TARGETS test_admin_realm)
endif()

coturn_add_test(test_ioaddr)
coturn_add_test(test_stun_msg)

# C++ wrapper over the STUN message API (src/client++/TurnMsgLib.h).
add_executable(test_turnmsglib test_turnmsglib.cpp)
target_include_directories(test_turnmsglib PRIVATE ../src/client++)
target_link_libraries(test_turnmsglib PRIVATE turnclient unity)
add_test(NAME test_turnmsglib COMMAND test_turnmsglib)
list(APPEND COTURN_TEST_TARGETS test_turnmsglib)
coturn_add_test(test_oauth_integrity)
coturn_add_test(test_saslprep)
coturn_add_test(test_stateless_nonce)
coturn_add_test(test_base64)
coturn_add_test(test_http_server ../src/apps/relay/http_buffer.c)
coturn_add_test(test_acme ../src/apps/relay/acme.c)
coturn_add_test(test_redis_conninfo ../src/apps/relay/dbdrivers/dbd_redis_conninfo.c)
coturn_add_test(test_log_min_level)
coturn_add_test(test_ratelimit ../src/server/ns_turn_ratelimit.c)
target_include_directories(test_ratelimit PRIVATE ../src/server ../src)

coturn_add_test(test_udp_pending ../src/apps/relay/turn_udp_pending.c)
target_include_directories(test_udp_pending PRIVATE ../src)
target_link_libraries(test_udp_pending PRIVATE Threads::Threads)

# DTLS half-open global + per-source caps. The accounting module is
# self-contained, so compile it into the test binary.
coturn_add_test(test_dtls_half_open ../src/apps/relay/turn_dtls_half_open.c)
target_include_directories(test_dtls_half_open PRIVATE ../src)

# convert_string_key_to_binary() lives in dbdriver.c, which is not linkable on
# its own (get_dbdriver() reaches turn_params and the driver getters), so the
# real source is compiled in with a link-seam stub. TURN_NO_* keeps get_dbdriver
# down to the always-present redis case, which the stub satisfies.
add_executable(test_convert_key
    test_convert_key.c
    test_convert_key_stub.c
    ../src/apps/relay/dbdrivers/dbdriver.c)
target_include_directories(test_convert_key PRIVATE
    ../src/apps/relay
    ../src/server
    ../src/apps/common
    ../src
    ../src/client)
target_compile_definitions(test_convert_key PRIVATE
    TURN_NO_MONGO TURN_NO_MYSQL TURN_NO_PQ TURN_NO_SQLITE TURN_NO_PROMETHEUS
    TURN_NO_SCTP TURN_NO_SYSTEMD TURN_NO_THREAD_BARRIERS TURN_NO_HIREDIS
    _FILE_OFFSET_BITS=64)
target_link_libraries(test_convert_key PRIVATE turnclient unity)
add_test(NAME test_convert_key COMMAND test_convert_key)
list(APPEND COTURN_TEST_TARGETS test_convert_key)

# Multiplex-peer demux table: per-session registration cap and per-session
# deregistration. The module is self-contained, so it is compiled together
# with the map implementation it uses.
coturn_add_test(test_mp_peer_table ../src/apps/relay/mp_peer_table.c ../src/server/ns_turn_maps.c)
target_include_directories(test_mp_peer_table PRIVATE ../src/server ../src)

# RFC 6062 per-allocation TCP connection cap. The allocation object is exercised
# directly: ns_turn_allocation.c does not open sockets, and the ioa_* symbols it
# references are stubs in the test.
coturn_add_test(test_tcp_connection ../src/server/ns_turn_allocation.c ../src/server/ns_turn_maps.c)
target_include_directories(test_tcp_connection PRIVATE ../src/server ../src)

# Alternate-server list regression test (#1988). The test compiles the real
# src/apps/relay/netengine.c into its own translation unit (to reach the static
# add_alt_server/del_alt_server), with link-only stubs for the rest of the
# relay in test_alt_server_stubs.c, so it needs the relay's full include set.
find_package(OpenSSL QUIET)
find_package(PkgConfig QUIET)
pkg_check_modules(LIBEVENT QUIET libevent)
coturn_add_test(test_alt_server_list test_alt_server_stubs.c
    ../src/server/ns_turn_maps.c ../src/apps/relay/turn_udp_pending.c)
target_include_directories(test_alt_server_list PRIVATE
    ../src/server
    ../src/apps/common
    ../src
    ../src/client
    ${OPENSSL_INCLUDE_DIR}
    ${LIBEVENT_INCLUDE_DIRS})
target_compile_definitions(test_alt_server_list PRIVATE
    TURN_NO_MONGO TURN_NO_MYSQL TURN_NO_PQ TURN_NO_PROMETHEUS
    TURN_NO_SCTP TURN_NO_SYSTEMD TURN_NO_THREAD_BARRIERS TURN_NO_HIREDIS
    _FILE_OFFSET_BITS=64)
# The #1988 bug left the list mutex locked; if it regresses, the follow-up
# add_alt_server blocks forever, so fail by timeout instead of hanging ctest.
set_tests_properties(test_alt_server_list PROPERTIES TIMEOUT 60)

# handle_udp_packet() is static in dtls_listener.c. The test includes that file
# so it can call the new-socket path, and stubs the rest of the relay. OpenSSL
# and libevent satisfy the symbols the listener references directly.
if(OPENSSL_FOUND AND LIBEVENT_FOUND)
    coturn_add_test(test_dtls_listener_uaf test_dtls_listener_uaf_stubs.c
        ../src/apps/relay/turn_udp_pending.c)
    target_include_directories(test_dtls_listener_uaf PRIVATE
        ../src/server
        ../src/apps/common
        ../src
        ../src/client
        ${OPENSSL_INCLUDE_DIR}
        ${LIBEVENT_INCLUDE_DIRS})
    target_compile_definitions(test_dtls_listener_uaf PRIVATE
        TURN_NO_MONGO TURN_NO_MYSQL TURN_NO_PQ TURN_NO_PROMETHEUS
        TURN_NO_SCTP TURN_NO_SYSTEMD TURN_NO_THREAD_BARRIERS TURN_NO_HIREDIS
        _FILE_OFFSET_BITS=64)
    target_link_directories(test_dtls_listener_uaf PRIVATE ${LIBEVENT_LIBRARY_DIRS})
    target_link_libraries(test_dtls_listener_uaf PRIVATE
        OpenSSL::SSL OpenSSL::Crypto ${LIBEVENT_LIBRARIES})
else()
    message(STATUS "OpenSSL/libevent not found; skipping test_dtls_listener_uaf")
endif()

# TURN server core (src/server/ns_turn_server.c). The core is written against
# the abstract ioa_* interface that src/apps/relay implements, so the test
# substitutes its own implementation of that interface and runs the server
# in-process with no socket, timer or database. ns_turn_server.c is compiled
# into the test translation unit to reach the static per-method handlers; the
# sibling server sources it needs are listed explicitly rather than linked from
# libturn_server, which would define ns_turn_server.c twice.
coturn_add_test(test_turn_server_send
    ../src/apps/relay/turn_udp_pending.c
    test_turn_server_stubs.c
    ../src/server/ns_turn_allocation.c
    ../src/server/ns_turn_maps.c
    ../src/server/ns_turn_maps_rtcp.c
    ../src/server/ns_turn_ratelimit.c)
target_include_directories(test_turn_server_send PRIVATE
    ../src/server
    ../src/apps/common
    ../src
    ../src/client
    ${OPENSSL_INCLUDE_DIR}
    ${LIBEVENT_INCLUDE_DIRS})
target_compile_definitions(test_turn_server_send PRIVATE
    TURN_NO_MONGO TURN_NO_MYSQL TURN_NO_PQ TURN_NO_PROMETHEUS
    TURN_NO_SCTP TURN_NO_SYSTEMD TURN_NO_THREAD_BARRIERS TURN_NO_HIREDIS
    _FILE_OFFSET_BITS=64)

# Relay port-allocator counter-wrap regression test (#1649). The allocator's
# uint32_t low/high cursors wrap after ~4G alloc/release operations on a pool;
# the old `high <= low` empty-pool guard then failed permanently. The test
# compiles the real src/apps/relay/turn_ports.c into its own translation unit
# (to reach the static turnports_* functions and the private struct), so it
# needs the relay's full include set.
coturn_add_test(test_turn_ports)
target_include_directories(test_turn_ports PRIVATE
    ../src/server
    ../src/apps/common
    ../src
    ../src/client
    ${OPENSSL_INCLUDE_DIR}
    ${LIBEVENT_INCLUDE_DIRS})
target_compile_definitions(test_turn_ports PRIVATE
    TURN_NO_MONGO TURN_NO_MYSQL TURN_NO_PQ TURN_NO_PROMETHEUS
    TURN_NO_SCTP TURN_NO_SYSTEMD TURN_NO_THREAD_BARRIERS TURN_NO_HIREDIS
    _FILE_OFFSET_BITS=64)

# detach_ioa_socket() TTL/TOS cache: a new fd must keep set_socket_options()
# values; the same-fd path must preserve the existing cache. Compiles the real
# ns_ioalib_engine_impl.c with link stubs for the rest of the relay.
find_package(OpenSSL QUIET)
pkg_check_modules(LIBEVENT QUIET libevent)
if(OPENSSL_FOUND AND LIBEVENT_FOUND)
    add_executable(test_detach_socket_ttl
        test_detach_socket_ttl.c
        test_detach_socket_ttl_stubs.c
        ../src/apps/relay/ns_ioalib_engine_impl.c
        ../src/apps/relay/turn_dtls_half_open.c
        ../src/apps/relay/turn_udp_pending.c)
    target_include_directories(test_detach_socket_ttl PRIVATE
        ../src/apps/relay
        ../src/server
        ../src/apps/common
        ../src
        ../src/client
        ${OPENSSL_INCLUDE_DIR}
        ${LIBEVENT_INCLUDE_DIRS})
    target_compile_definitions(test_detach_socket_ttl PRIVATE
        TURN_NO_MONGO TURN_NO_MYSQL TURN_NO_PQ TURN_NO_PROMETHEUS
        TURN_NO_SCTP TURN_NO_SYSTEMD TURN_NO_THREAD_BARRIERS TURN_NO_HIREDIS
        _FILE_OFFSET_BITS=64)
    target_link_directories(test_detach_socket_ttl PRIVATE ${LIBEVENT_LIBRARY_DIRS})
    target_link_libraries(test_detach_socket_ttl PRIVATE
        turnclient unity OpenSSL::SSL OpenSSL::Crypto ${LIBEVENT_LIBRARIES})
    add_test(NAME test_detach_socket_ttl COMMAND test_detach_socket_ttl)
    list(APPEND COTURN_TEST_TARGETS test_detach_socket_ttl)

    add_executable(test_ioa_timer
        test_ioa_timer.c
        test_detach_socket_ttl_stubs.c
        ../src/apps/relay/ns_ioalib_engine_impl.c
        ../src/apps/relay/turn_dtls_half_open.c
        ../src/apps/relay/turn_udp_pending.c)
    target_include_directories(test_ioa_timer PRIVATE
        ../src/apps/relay ../src/server ../src/apps/common ../src ../src/client
        ${OPENSSL_INCLUDE_DIR} ${LIBEVENT_INCLUDE_DIRS})
    target_compile_definitions(test_ioa_timer PRIVATE
        TURN_NO_MONGO TURN_NO_MYSQL TURN_NO_PQ TURN_NO_PROMETHEUS
        TURN_NO_SCTP TURN_NO_SYSTEMD TURN_NO_THREAD_BARRIERS TURN_NO_HIREDIS
        _FILE_OFFSET_BITS=64
        event_new=test_event_new event_add=test_event_add event_free=test_event_free)
    target_link_directories(test_ioa_timer PRIVATE ${LIBEVENT_LIBRARY_DIRS})
    target_link_libraries(test_ioa_timer PRIVATE
        turnclient unity OpenSSL::SSL OpenSSL::Crypto ${LIBEVENT_LIBRARIES})
    add_test(NAME test_ioa_timer COMMAND test_ioa_timer)
    list(APPEND COTURN_TEST_TARGETS test_ioa_timer)
else()
    message(STATUS "OpenSSL/libevent not found; skipping test_detach_socket_ttl")
endif()

# Session traffic reporting: capture logs, Redis payloads and Prometheus calls
# while running the real engine with counters above UINT32_MAX.
if(OPENSSL_FOUND AND LIBEVENT_FOUND)
    coturn_add_test(test_session_traffic
        test_session_traffic_stubs.c
        ../src/apps/relay/turn_dtls_half_open.c
        ../src/apps/relay/turn_udp_pending.c)
    target_include_directories(test_session_traffic PRIVATE
        ../src/server ../src/apps/common ../src ../src/client
        ${OPENSSL_INCLUDE_DIR} ${LIBEVENT_INCLUDE_DIRS})
    target_compile_definitions(test_session_traffic PRIVATE
        TURN_NO_MONGO TURN_NO_MYSQL TURN_NO_PQ TURN_NO_PROMETHEUS
        TURN_NO_SCTP TURN_NO_SYSTEMD TURN_NO_THREAD_BARRIERS
        _FILE_OFFSET_BITS=64)
    target_link_directories(test_session_traffic PRIVATE ${LIBEVENT_LIBRARY_DIRS})
    target_link_libraries(test_session_traffic PRIVATE
        OpenSSL::SSL OpenSSL::Crypto ${LIBEVENT_LIBRARIES})

    coturn_add_test(test_wildcard_udp_pktinfo
        test_session_traffic_stubs.c
        ../src/apps/relay/turn_dtls_half_open.c
        ../src/apps/relay/turn_udp_pending.c)
    target_include_directories(test_wildcard_udp_pktinfo PRIVATE
        ../src/server ../src/apps/common ../src ../src/client
        ${OPENSSL_INCLUDE_DIR} ${LIBEVENT_INCLUDE_DIRS})
    target_compile_definitions(test_wildcard_udp_pktinfo PRIVATE
        TURN_NO_MONGO TURN_NO_MYSQL TURN_NO_PQ TURN_NO_PROMETHEUS
        TURN_NO_SCTP TURN_NO_SYSTEMD TURN_NO_THREAD_BARRIERS TURN_NO_HIREDIS
        _FILE_OFFSET_BITS=64)
    target_link_directories(test_wildcard_udp_pktinfo PRIVATE ${LIBEVENT_LIBRARY_DIRS})
    target_link_libraries(test_wildcard_udp_pktinfo PRIVATE
        OpenSSL::SSL OpenSSL::Crypto ${LIBEVENT_LIBRARIES})
endif()

# SQLite DB-driver interface test. Compiles the driver in isolation with a small
# support/stub layer, so it needs the same include set the relay build uses.
find_package(SQLite QUIET)
if(SQLite_FOUND)
    find_package(OpenSSL QUIET)
    pkg_check_modules(LIBEVENT QUIET libevent)
    add_executable(test_sqlite_dbd
        test_sqlite_dbd.c
        test_sqlite_support.c
        ../src/apps/relay/dbdrivers/dbd_sqlite.c)
    target_include_directories(test_sqlite_dbd PRIVATE
        ../src/apps/relay
        ../src/server
        ../src/apps/common
        ../src
        ../src/client
        ${OPENSSL_INCLUDE_DIR}
        ${LIBEVENT_INCLUDE_DIRS})
    target_compile_definitions(test_sqlite_dbd PRIVATE
        TURN_NO_MONGO TURN_NO_MYSQL TURN_NO_PQ TURN_NO_PROMETHEUS
        TURN_NO_SCTP TURN_NO_SYSTEMD TURN_NO_THREAD_BARRIERS TURN_NO_HIREDIS
        _FILE_OFFSET_BITS=64)
    target_link_libraries(test_sqlite_dbd PRIVATE turnclient unity SQLite::sqlite)
    add_test(NAME test_sqlite_dbd COMMAND test_sqlite_dbd)
    list(APPEND COTURN_TEST_TARGETS test_sqlite_dbd)
else()
    message(STATUS "SQLite not found; skipping test_sqlite_dbd")
endif()

# PostgreSQL DB-driver interface test. libpq is replaced by a capturing stub, so
# only the libpq *headers* are needed (not the library or a server). The shared
# relay stubs come from test_sqlite_support.c.
find_path(LIBPQ_INCLUDE_DIR libpq-fe.h
    HINTS /opt/homebrew/opt/libpq/include /usr/local/opt/libpq/include
          /usr/include/postgresql /usr/local/include)
if(LIBPQ_INCLUDE_DIR)
    find_package(OpenSSL QUIET)
    pkg_check_modules(LIBEVENT QUIET libevent)
    add_executable(test_pgsql_dbd
        test_pgsql_dbd.c
        test_pgsql_stub.c
        test_sqlite_support.c
        ../src/apps/relay/dbdrivers/dbd_pgsql.c)
    target_include_directories(test_pgsql_dbd PRIVATE
        ../src/apps/relay
        ../src/server
        ../src/apps/common
        ../src
        ../src/client
        ${LIBPQ_INCLUDE_DIR}
        ${OPENSSL_INCLUDE_DIR}
        ${LIBEVENT_INCLUDE_DIRS})
    # NB: TURN_NO_PQ is intentionally NOT defined, so the driver body compiles.
    target_compile_definitions(test_pgsql_dbd PRIVATE
        TURN_NO_MONGO TURN_NO_MYSQL TURN_NO_PROMETHEUS
        TURN_NO_SCTP TURN_NO_SYSTEMD TURN_NO_THREAD_BARRIERS TURN_NO_HIREDIS
        _FILE_OFFSET_BITS=64)
    target_link_libraries(test_pgsql_dbd PRIVATE turnclient unity)
    add_test(NAME test_pgsql_dbd COMMAND test_pgsql_dbd)
    set_tests_properties(test_pgsql_dbd PROPERTIES FAIL_REGULAR_EXPRESSION "DBMARK|TAILMARK")
    list(APPEND COTURN_TEST_TARGETS test_pgsql_dbd)
else()
    message(STATUS "libpq headers not found; skipping test_pgsql_dbd")
endif()

# MySQL DB-driver interface test. libmysqlclient is replaced by a capturing stub,
# so only the MySQL *headers* are needed. OpenSSL is linked for the (compiled but
# never called) decryptPassword() path. Shared relay stubs from
# test_sqlite_support.c.
find_path(MYSQL_INCLUDE_DIR mysql.h
    HINTS /opt/homebrew/opt/mysql-client/include/mysql /opt/homebrew/opt/mysql/include/mysql
          /usr/local/opt/mysql-client/include/mysql /usr/include/mysql /usr/local/include/mysql)
if(MYSQL_INCLUDE_DIR)
    find_package(OpenSSL QUIET)
    pkg_check_modules(LIBEVENT QUIET libevent)
    add_executable(test_mysql_dbd
        test_mysql_dbd.c
        test_mysql_stub.c
        test_sqlite_support.c
        ../src/apps/relay/dbdrivers/dbd_mysql.c)
    target_include_directories(test_mysql_dbd PRIVATE
        ../src/apps/relay
        ../src/server
        ../src/apps/common
        ../src
        ../src/client
        ${MYSQL_INCLUDE_DIR}
        ${OPENSSL_INCLUDE_DIR}
        ${LIBEVENT_INCLUDE_DIRS})
    # NB: TURN_NO_MYSQL is intentionally NOT defined, so the driver body compiles.
    target_compile_definitions(test_mysql_dbd PRIVATE
        TURN_NO_MONGO TURN_NO_PQ TURN_NO_PROMETHEUS
        TURN_NO_SCTP TURN_NO_SYSTEMD TURN_NO_THREAD_BARRIERS TURN_NO_HIREDIS
        _FILE_OFFSET_BITS=64)
    target_link_libraries(test_mysql_dbd PRIVATE turnclient unity)
    if(OPENSSL_FOUND)
        target_link_libraries(test_mysql_dbd PRIVATE OpenSSL::Crypto)
    endif()
    add_test(NAME test_mysql_dbd COMMAND test_mysql_dbd)
    set_tests_properties(test_mysql_dbd PROPERTIES FAIL_REGULAR_EXPRESSION "DBMARK|TAILMARK")
    list(APPEND COTURN_TEST_TARGETS test_mysql_dbd)
else()
    message(STATUS "MySQL headers not found; skipping test_mysql_dbd")
endif()

# Redis format-string injection regression test.
# Compiles the real hiredis_libevent2.c (included by the test) with a capturing
# redisAsyncCommand() stub and asserts attacker-controlled USERNAME/REALM never
# enter the Redis command format string. Needs only the hiredis + libevent
# headers (the hiredis library itself is stubbed out).
pkg_check_modules(HIREDIS QUIET hiredis)
pkg_check_modules(LIBEVENT QUIET libevent)
if(HIREDIS_FOUND AND LIBEVENT_FOUND)
    find_package(OpenSSL QUIET)
    add_executable(test_redis_format test_redis_format.c)
    target_include_directories(test_redis_format PRIVATE
        ../src/apps/relay
        ../src/server
        ../src/apps/common
        ../src
        ../src/client
        ${HIREDIS_INCLUDE_DIRS}
        ${OPENSSL_INCLUDE_DIR}
        ${LIBEVENT_INCLUDE_DIRS})
    target_link_directories(test_redis_format PRIVATE ${LIBEVENT_LIBRARY_DIRS})
    target_link_libraries(test_redis_format PRIVATE turnclient unity ${LIBEVENT_LIBRARIES})
    add_test(NAME test_redis_format COMMAND test_redis_format)
    list(APPEND COTURN_TEST_TARGETS test_redis_format)

    # Uses real hiredis/libevent cleanup and wraps event_new() only to inject
    # deterministic read/write event allocation failures.
    add_executable(test_redis_libevent_cleanup test_redis_libevent_cleanup.c)
    target_include_directories(test_redis_libevent_cleanup PRIVATE
        ../src/apps/relay
        ../src/server
        ../src/apps/common
        ../src
        ../src/client
        ${HIREDIS_INCLUDE_DIRS}
        ${OPENSSL_INCLUDE_DIR}
        ${LIBEVENT_INCLUDE_DIRS})
    target_link_directories(test_redis_libevent_cleanup PRIVATE
        ${HIREDIS_LIBRARY_DIRS}
        ${LIBEVENT_LIBRARY_DIRS})
    target_link_libraries(test_redis_libevent_cleanup PRIVATE
        turnclient unity ${HIREDIS_LIBRARIES} ${LIBEVENT_LIBRARIES})
    add_test(NAME test_redis_libevent_cleanup COMMAND test_redis_libevent_cleanup)
    list(APPEND COTURN_TEST_TARGETS test_redis_libevent_cleanup)
else()
    message(STATUS "hiredis/libevent not found; skipping Redis tests")
endif()

# Vendored Prometheus client (src/prometheus). Fully self-contained: only the
# client sources plus pthread are needed, no turnclient/microhttpd.
add_executable(test_prometheus
    test_prometheus.c
    ../src/prometheus/prom.c)
target_include_directories(test_prometheus PRIVATE ../src/prometheus)
find_package(Threads REQUIRED)
target_link_libraries(test_prometheus PRIVATE unity Threads::Threads)
add_test(NAME test_prometheus COMMAND test_prometheus)
list(APPEND COTURN_TEST_TARGETS test_prometheus)

if(TARGET turnserver AND NOT CMAKE_CROSSCOMPILING)
    add_test(NAME test_udp_to_tcp_write_limit COMMAND ${CMAKE_COMMAND}
        "-Dserver=$<TARGET_FILE:turnserver>"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/test_udp_to_tcp_write_limit.cmake")
    list(APPEND COTURN_TEST_TARGETS turnserver)
endif()

if(TARGET turnadmin AND NOT CMAKE_CROSSCOMPILING)
    get_target_property(db_definitions turnserver COMPILE_DEFINITIONS)
    add_test(NAME test_db_diagnostics COMMAND ${CMAKE_COMMAND}
        "-Dserver=$<TARGET_FILE:turnserver>"
        "-Dadmin=$<TARGET_FILE_DIR:turnserver>/turnadmin${CMAKE_EXECUTABLE_SUFFIX}"
        "-Ddisabled=${db_definitions}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/test_db_diagnostics.cmake")
    list(APPEND COTURN_TEST_TARGETS turnadmin)
endif()

add_custom_target(check
    COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure
    DEPENDS ${COTURN_TEST_TARGETS}
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
)
