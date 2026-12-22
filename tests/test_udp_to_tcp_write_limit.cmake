# SPDX-License-Identifier: BSD-3-Clause
cmake_minimum_required(VERSION 3.10)

# Stop before opening listeners. Reaching the conflicting relay options
# diagnostic means the limit was accepted by the real option parser.
function(check_limit value expected)
    set(config "${CMAKE_CURRENT_BINARY_DIR}/udp-to-tcp-write-limit.conf")
    file(WRITE "${config}" "udp-to-tcp-write-limit=${value}\n")
    foreach(source IN ITEMS command_line config_file)
        if(source STREQUAL command_line)
            set(args -n "--udp-to-tcp-write-limit=${value}")
        else()
            set(args -c "${config}")
        endif()
        execute_process(COMMAND "${server}" ${args} --log-file=stdout --no-udp-relay --no-tcp-relay
            OUTPUT_VARIABLE out ERROR_VARIABLE err RESULT_VARIABLE result TIMEOUT 10)
        if(NOT result MATCHES "^[1-9][0-9]*$" OR NOT "${out}${err}" MATCHES "${expected}")
            message(FATAL_ERROR "Unexpected result for ${source} value '${value}': ${result} ${out}${err}")
        endif()
    endforeach()
    file(REMOVE "${config}")
endfunction()

foreach(value IN ITEMS 32768 131072 262144 16777216)
    check_limit("${value}" "no-udp-relay and --no-tcp-relay")
endforeach()
foreach(value IN ITEMS "" 0 -1 32767 16777217 18446744073709551616 128KiB 131072x +131072)
    check_limit("${value}" "Invalid udp-to-tcp-write-limit")
endforeach()
