# SPDX-License-Identifier: BSD-3-Clause
cmake_minimum_required(VERSION 3.10)

# Exercise real output, including stderr from parsers and driver callbacks.
# Reject the input before connecting, so no database service is required.
function(check_output expected)
    execute_process(COMMAND ${ARGN}
        OUTPUT_VARIABLE out ERROR_VARIABLE err RESULT_VARIABLE result TIMEOUT 10)
    if(NOT result MATCHES "^[0-9]+$")
        message(FATAL_ERROR "Process failed: ${result}")
    endif()
    set(output "${out}${err}")
    if(output MATCHES "DBMARK|TAILMARK" OR NOT output MATCHES "${expected}")
        message(FATAL_ERROR "Expected '${expected}' without connection data. Got: ${output}")
    endif()
endfunction()

set(config "${CMAKE_CURRENT_BINARY_DIR}/db-diagnostics.conf")
file(WRITE "${config}" "# comment\nunknownDBMARK\nrealm=TAILMARK;\n")
# Stop after option parsing, before any listeners start.
check_output("Bad configuration format on line 2.*Configuration line 3 ends with a semicolon" "${server}"
    -c "${config}" --log-file=stdout --listening-port=999999)
file(REMOVE "${config}")

if(NOT "TURN_NO_HIREDIS" IN_LIST disabled)
    foreach(key password pwd passwd secret)
        check_output("Invalid Redis user DB configuration" "${admin}" -l -N
            "host=DBMARK ${key}=DBMARK&TAILMARK\tTAILMARK TAILMARK")
    endforeach()
endif()
if(NOT "TURN_NO_MYSQL" IN_LIST disabled)
    check_output("Invalid MySQL DB configuration" "${admin}" -l -M
        "host=DBMARK password=DBMARK&TAILMARK TAILMARK")
endif()
if(NOT "TURN_NO_PQ" IN_LIST disabled)
    check_output("Invalid PostgreSQL DB configuration" "${admin}" -l -e
        "host=DBMARK\tpassword = 'DBMARK TAILMARK' TAILMARK")
    check_output("Invalid PostgreSQL DB configuration" "${admin}" -l -e
        "postgresql://localhost/db?password=DBMARK@TAILMARK&invalidDBMARK=x")
endif()
if(NOT "TURN_NO_MONGO" IN_LIST disabled)
    foreach(value "DBMARK/TAILMARK" "DBMARK@TAILMARK" "DBMARK&secret=TAILMARK")
        check_output("Invalid MongoDB connection URI" "${admin}" -l -J
            "mongodb://user:${value}@localhost:invalid/db")
    endforeach()
endif()
if(NOT "TURN_NO_SQLITE" IN_LIST disabled)
    check_output("Cannot open SQLite DB" "${admin}" -l -b
        "${CMAKE_CURRENT_BINARY_DIR}/missingDBMARK/TAILMARK.db")
endif()
