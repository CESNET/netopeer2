if(NOT NP2SRV_VERSION)
    message(FATAL_ERROR "Please use the root CMakeLists file instead.")
endif()

include(CheckSymbolExists)

project(netopeer2-cli C)

# set version
set(NP2CLI_VERSION 2.2.1)

# configure CLI prompt
set(CLI_PROMPT ">" CACHE STRING "Set the CLI prompt (a space is automatically appended at the end)")

# compat checks, the sources define _GNU_SOURCE
list(APPEND CMAKE_REQUIRED_DEFINITIONS -D_GNU_SOURCE)
check_symbol_exists(eaccess "unistd.h" HAVE_EACCESS)
check_symbol_exists(mkstemps "stdlib.h" HAVE_MKSTEMPS)
list(REMOVE_ITEM CMAKE_REQUIRED_DEFINITIONS -D_GNU_SOURCE)

# dependencies - the crypto library of libnetconf2, the CLI uses it directly
if(LibNETCONF2_TLS)
    if(LibNETCONF2_TLS_BACKEND STREQUAL "MbedTLS")
        find_package(MbedTLS 3.5.0 REQUIRED)
        set(HAVE_MBEDTLS TRUE)
    else()
        find_package(OpenSSL 3.0.0 REQUIRED)
    endif()
endif()

configure_file("${CMAKE_CURRENT_SOURCE_DIR}/cli_config.h.in" "${PROJECT_BINARY_DIR}/cli_config.h" ESCAPE_QUOTES @ONLY)

# source files
set(CLI_SRC
    main.c
    commands.c
    completion.c
    configuration.c
    linenoise/linenoise.c
    linenoise/utf8.c)

# netopeer2-cli target
add_executable(netopeer2-cli ${CLI_SRC})

target_link_libraries(netopeer2-cli PRIVATE np2compat LibNETCONF2::netconf2 LibYANG::yang)

# the generated cli_config.h
target_include_directories(netopeer2-cli PRIVATE ${PROJECT_BINARY_DIR})

# the crypto library of libnetconf2
if(LibNETCONF2_TLS)
    if(HAVE_MBEDTLS)
        target_link_libraries(netopeer2-cli PRIVATE ${MBEDTLS_LIBRARIES})
        target_include_directories(netopeer2-cli PRIVATE ${MBEDTLS_INCLUDE_DIRS})
    else()
        target_link_libraries(netopeer2-cli PRIVATE ${OPENSSL_LIBRARIES})
        target_include_directories(netopeer2-cli PRIVATE ${OPENSSL_INCLUDE_DIR})
    endif()
endif()

# install
install(TARGETS netopeer2-cli DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/doc/netopeer2-cli.1 DESTINATION ${CMAKE_INSTALL_MANDIR}/man1)
