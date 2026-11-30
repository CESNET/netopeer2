if(NOT NP2SRV_VERSION)
    message(FATAL_ERROR "Please use the root CMakeLists file instead.")
endif()

include(CheckFunctionExists)

project(netopeer2-cli C)

# set version
set(NP2CLI_VERSION 2.2.1)

# configure CLI prompt
set(CLI_PROMPT ">" CACHE STRING "Set the CLI prompt (a space is automatically appended at the end)")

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
include_directories(${PROJECT_BINARY_DIR})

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

target_link_libraries(netopeer2-cli np2compat)
target_link_libraries(netopeer2-cli ${CMAKE_THREAD_LIBS_INIT})
target_link_libraries(netopeer2-cli LibYANG::yang)
target_link_libraries(netopeer2-cli LibNETCONF2::netconf2)

# the crypto library of libnetconf2
if(LibNETCONF2_TLS)
    if(HAVE_MBEDTLS)
        target_link_libraries(netopeer2-cli ${MBEDTLS_LIBRARIES})
        include_directories(${MBEDTLS_INCLUDE_DIRS})
    else()
        target_link_libraries(netopeer2-cli ${OPENSSL_LIBRARIES})
        include_directories(${OPENSSL_INCLUDE_DIR})
    endif()
endif()

# compat checks
check_function_exists(eaccess HAVE_EACCESS)
check_function_exists(mkstemps HAVE_MKSTEMPS)
if(HAVE_MKSTEMPS)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -DHAVE_MKSTEMPS")
endif(HAVE_MKSTEMPS)

# install
install(TARGETS netopeer2-cli DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/doc/netopeer2-cli.1 DESTINATION ${CMAKE_INSTALL_MANDIR}/man1)
