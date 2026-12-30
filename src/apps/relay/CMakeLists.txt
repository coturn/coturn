##
# SPDX-License-Identifier: BSD-3-Clause
#
# https://opensource.org/license/bsd-3-clause
#
# Copyright (C) 2021 Kang Lin <kl222@126.com>
#
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions
# are met:
# 1. Redistributions of source code must retain the above copyright
#    notice, this list of conditions and the following disclaimer.
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in the
#    documentation and/or other materials provided with the distribution.
# 3. Neither the name of the project nor the names of its contributors
#    may be used to endorse or promote products derived from this software
#    without specific prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS'' AND
# ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
# ARE DISCLAIMED.  IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
# OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
# HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
# LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
# OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
# SUCH DAMAGE.
##

project(turnserver)

check_function_exists("pthread_barrier_init" HAVE_THREAD_BARRIERS)
if(NOT HAVE_THREAD_BARRIERS)
    list(APPEND turnserver_DEFINED TURN_NO_THREAD_BARRIERS)
endif()

if(MSVC OR MINGW)
    list(APPEND turnserver_LIBS iphlpapi)
endif()

set(HEADER_FILES
    tls_listener.h
    mainrelay.h
    turn_admin_server.h
    dtls_listener.h
    libtelnet.h
    ns_ioalib_impl.h
    ns_sm.h
    turn_ports.h
    turn_dtls_half_open.h
    turn_udp_pending.h
    turn_pending_source.h
    userdb.h
    mp_peer_table.h
    dbdrivers/dbdriver.h
    prom_server.h
    dbdrivers/dbd_redis.h
    )

set(SOURCE_FILES
    mainrelay.c
    netengine.c
    libtelnet.c
    turn_admin_server.c
    tls_listener.c
    dtls_listener.c
    ns_ioalib_engine_impl.c
    turn_dtls_half_open.c
    turn_udp_pending.c
    mp_peer_table.c
    turn_ports.c
    http_server.c
    http_buffer.c
    acme.c
    userdb.c
    dbdrivers/dbdriver.c
    prom_server.c
    dbdrivers/dbd_redis.c
    )

set(WITH_EBPF AUTO CACHE STRING "Build the Linux UDP listener eBPF filter (AUTO, ON, or OFF)")
set_property(CACHE WITH_EBPF PROPERTY STRINGS AUTO ON OFF)
set(turn_ebpf_build OFF)
if(WITH_EBPF OR WITH_EBPF STREQUAL "AUTO")
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        find_package(PkgConfig QUIET)
        if(PkgConfig_FOUND)
            pkg_check_modules(LIBBPF QUIET IMPORTED_TARGET libbpf>=1.0)
        endif()
        find_program(BPF_CLANG clang)
        find_program(BPFTOOL bpftool)
        if(LIBBPF_FOUND AND BPF_CLANG AND BPFTOOL)
            set(bpf_probe "${CMAKE_CURRENT_BINARY_DIR}/CMakeFiles/ebpf-probe")
            file(MAKE_DIRECTORY "${bpf_probe}")
            execute_process(COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/ebpf/build-skeleton.sh"
                "${BPF_CLANG}" "${BPFTOOL}" "${bpf_probe}/turn_filter.skel.h"
                -I/usr/include/${CMAKE_LIBRARY_ARCHITECTURE} ${LIBBPF_CFLAGS}
                RESULT_VARIABLE bpf_status ERROR_VARIABLE bpf_error)
            if(bpf_status STREQUAL "0")
                set(turn_ebpf_build ON)
            endif()
        endif()
    endif()

    if(NOT turn_ebpf_build)
        set(bpf_requirements "eBPF requires Linux, libbpf >= 1.0, Linux UAPI headers, bpftool and clang with the BPF target")
        if(WITH_EBPF STREQUAL "AUTO")
            message(STATUS "Building without eBPF. ${bpf_requirements}")
        else()
            message(FATAL_ERROR "${bpf_requirements}\n${bpf_error}")
        endif()
    endif()
endif()

if(turn_ebpf_build)
    message(STATUS "Building with eBPF")
    set(skeleton ${CMAKE_CURRENT_BINARY_DIR}/turn_filter.skel.h)
    add_custom_command(OUTPUT ${skeleton}
        COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/ebpf/build-skeleton.sh
            ${BPF_CLANG} ${BPFTOOL} ${skeleton}
            -I/usr/include/${CMAKE_LIBRARY_ARCHITECTURE} ${LIBBPF_CFLAGS}
        DEPENDS ebpf/build-skeleton.sh ebpf/turn_filter.bpf.c ebpf/turn_filter_shared.h
        BYPRODUCTS turn_filter.bpf.o
        VERBATIM)
    add_custom_target(turn_filter_skeleton DEPENDS ${skeleton})
    list(APPEND SOURCE_FILES ebpf/turn_ebpf.c)
    list(APPEND HEADER_FILES ebpf/turn_ebpf.h ebpf/turn_filter_shared.h)
    list(APPEND turnserver_include_dirs ${CMAKE_CURRENT_BINARY_DIR} ${CMAKE_CURRENT_SOURCE_DIR})
    list(APPEND turnserver_LIBS PkgConfig::LIBBPF)
    list(APPEND turnserver_DEFINED TURN_HAVE_EBPF)
endif()

find_package(SQLite)
if(SQLite_FOUND)
    list(APPEND turnserver_LIBS SQLite::sqlite)
    list(APPEND SOURCE_FILES dbdrivers/dbd_sqlite.c)
    list(APPEND HEADER_FILES dbdrivers/dbd_sqlite.h)
else()
    list(APPEND turnserver_DEFINED TURN_NO_SQLITE)
endif()

find_package(PostgreSQL)
if(PostgreSQL_FOUND)
    list(APPEND turnserver_LIBS PostgreSQL::pq)
    list(APPEND SOURCE_FILES dbdrivers/dbd_pgsql.c)
    list(APPEND HEADER_FILES dbdrivers/dbd_pgsql.h)
else()
    list(APPEND turnserver_DEFINED TURN_NO_PQ)
endif()

option(WITH_MYSQL "Use mysql" ON)
if(WITH_MYSQL)
    find_package(MySQL)
    if(MySQL_FOUND)
    list(APPEND turnserver_LIBS MySQL::mysql)
    list(APPEND SOURCE_FILES dbdrivers/dbd_mysql.c)
      list(APPEND HEADER_FILES dbdrivers/dbd_mysql.h)
    else()
        list(APPEND turnserver_DEFINED TURN_NO_MYSQL)
    endif()
else()
    list(APPEND turnserver_DEFINED TURN_NO_MYSQL)
endif()

if(WIN32 OR APPLE)
	find_package(mongoc-1.0)
	if(mongoc-1.0_FOUND)
		list(APPEND turnserver_LIBS mongo::mongoc_shared)
    list(APPEND SOURCE_FILES dbdrivers/dbd_mongo.c)
		list(APPEND HEADER_FILES dbdrivers/dbd_mongo.h)
	else()
		list(APPEND turnserver_DEFINED TURN_NO_MONGO)
	endif()
else()
	find_package(mongo)
	if(mongo_FOUND)
        list(APPEND turnserver_LIBS mongo)
        list(APPEND SOURCE_FILES dbdrivers/dbd_mongo.c)
		list(APPEND HEADER_FILES dbdrivers/dbd_mongo.h)
	else()
        list(APPEND turnserver_DEFINED TURN_NO_MONGO)
	endif()
endif()

pkg_check_modules(HIREDIS IMPORTED_TARGET hiredis)
if(HIREDIS_FOUND)
    list(APPEND turnserver_LIBS PkgConfig::HIREDIS)
    list(APPEND SOURCE_FILES hiredis_libevent2.c dbdrivers/dbd_redis.c dbdrivers/dbd_redis_conninfo.c)
    list(APPEND HEADER_FILES hiredis_libevent2.h dbdrivers/dbd_redis.h dbdrivers/dbd_redis_conninfo.h)
    # Optional TLS transport to Redis, provided by the separate hiredis_ssl library.
    pkg_check_modules(HIREDIS_SSL IMPORTED_TARGET hiredis_ssl)
    if(HIREDIS_SSL_FOUND)
        list(APPEND turnserver_LIBS PkgConfig::HIREDIS_SSL)
        list(APPEND turnserver_DEFINED TURN_HAVE_HIREDIS_SSL)
    endif()
else()
    list(APPEND turnserver_DEFINED TURN_NO_HIREDIS)
endif()

if(UNIX AND (NOT APPLE))
    find_package(libsystemd)
    if(NOT libsystemd_FOUND)
        list(APPEND turnserver_DEFINED TURN_NO_SYSTEMD)
    endif()
else()
    list(APPEND turnserver_DEFINED TURN_NO_SYSTEMD)
endif()

# Prometheus exporter.
#
# coturn ships a minimal, self-contained Prometheus client under
# src/prometheus and builds it straight from these sources. The exporter is
# always compiled in; the runtime --prometheus flag controls whether it is
# actually started. libmicrohttpd serves the /metrics endpoint and is a
# required build dependency (provided by vcpkg on Windows) -- except in the
# fuzzing build (FUZZER), whose image has no libmicrohttpd and no use for the
# metrics endpoint.
find_package(MicroHTTPD)
if(MicroHTTPD_FOUND)
    list(APPEND SOURCE_FILES ${CMAKE_SOURCE_DIR}/src/prometheus/prom.c)
    list(APPEND HEADER_FILES ${CMAKE_SOURCE_DIR}/src/prometheus/prom.h)
    list(APPEND turnserver_LIBS ${MicroHTTPD_LIBRARIES})
    list(APPEND turnserver_include_dirs
        ${CMAKE_SOURCE_DIR}/src/prometheus
        ${MicroHTTPD_INCLUDE_DIRS})
elseif(FUZZER)
    message(STATUS "libmicrohttpd not found; building fuzzing targets without the Prometheus exporter")
    list(APPEND turnserver_DEFINED TURN_NO_PROMETHEUS)
else()
    message(FATAL_ERROR "libmicrohttpd not found. Install libmicrohttpd-dev "
        "(or set MicroHTTPD_ROOT). See docs/Prometheus.md")
endif()

list(APPEND turnserver_DEFINED TURN_NO_SCTP)

message("turnserver_LIBS:${turnserver_LIBS}")

add_executable(${PROJECT_NAME} ${SOURCE_FILES} ${HEADER_FILES})
target_link_libraries(${PROJECT_NAME} PRIVATE turn_server ${turnserver_LIBS})
target_include_directories(${PROJECT_NAME} PRIVATE ${turnserver_include_dirs})
target_compile_definitions(${PROJECT_NAME} PRIVATE ${turnserver_DEFINED})
set_target_properties(${PROJECT_NAME} PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
    )

# The admin test includes turn_admin_server.c to exercise its static dispatcher
# with fake I/O. Link the remaining relay code with the same optional drivers.
if(BUILD_TESTING)
    set(admin_test_sources ${SOURCE_FILES})
    list(REMOVE_ITEM admin_test_sources turn_admin_server.c)
    add_executable(test_admin_realm ${CMAKE_SOURCE_DIR}/tests/test_admin_realm.c ${admin_test_sources})
    target_compile_definitions(test_admin_realm PRIVATE ${turnserver_DEFINED} main=turnserver_main)
    target_include_directories(test_admin_realm PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${turnserver_include_dirs})
    target_link_libraries(test_admin_realm PRIVATE turn_server ${turnserver_LIBS})
endif()

if(turn_ebpf_build)
    add_dependencies(turnserver turn_filter_skeleton)
    if(BUILD_TESTING)
        add_dependencies(test_admin_realm turn_filter_skeleton)
    endif()
endif()

INSTALL(TARGETS ${PROJECT_NAME}
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
        COMPONENT Runtime
    )

install(DIRECTORY
        $<TARGET_FILE_DIR:${PROJECT_NAME}>/
    DESTINATION DESTINATION "${CMAKE_INSTALL_BINDIR}"
        COMPONENT Runtime
        USE_SOURCE_PERMISSIONS
    )

if(WIN32)
    add_custom_target(turnadmin ALL
        COMMAND
            ${CMAKE_COMMAND} -E copy $<TARGET_FILE:${PROJECT_NAME}> $<TARGET_FILE_DIR:${PROJECT_NAME}>/turnadmin.exe
        DEPENDS ${PROJECT_NAME})
    INSTALL(FILES $<TARGET_FILE_DIR:${PROJECT_NAME}>/turnadmin.exe
    DESTINATION "${CMAKE_INSTALL_BINDIR}"
            COMPONENT Runtime)
else()
    add_custom_target(turnadmin ALL
        COMMAND
            ${CMAKE_COMMAND} -E create_symlink $<TARGET_FILE_NAME:${PROJECT_NAME}> $<TARGET_FILE_DIR:${PROJECT_NAME}>/turnadmin
        DEPENDS ${PROJECT_NAME})
    INSTALL(FILES $<TARGET_FILE_DIR:${PROJECT_NAME}>/turnadmin
        DESTINATION "${CMAKE_INSTALL_BINDIR}"
            COMPONENT Runtime
		)
endif()
