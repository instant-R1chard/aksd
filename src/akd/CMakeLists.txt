cmake_minimum_required(VERSION 3.10)
project(akd VERSION 3.0.0 LANGUAGES C)

# 多架构支持
if(DEFINED ENV{ARCH})
    set(TARGET_ARCH $ENV{ARCH})
else()
    set(TARGET_ARCH "x86_64")
endif()

if(TARGET_ARCH STREQUAL "mipsel")
    set(CMAKE_C_COMPILER "mipsel-openwrt-linux-gnu-gcc")
    set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
elseif(TARGET_ARCH STREQUAL "mips")
    set(CMAKE_C_COMPILER "mips-openwrt-linux-gnu-gcc")
    set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
elseif(TARGET_ARCH STREQUAL "aarch64")
    set(CMAKE_C_COMPILER "aarch64-openwrt-linux-gnu-gcc")
    set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
elseif(TARGET_ARCH STREQUAL "arm")
    set(CMAKE_C_COMPILER "arm-openwrt-linux-gnu-gcc")
    set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
else()
    set(TARGET_ARCH "x86_64")
endif()

find_package(PkgConfig REQUIRED)
pkg_check_modules(CURL REQUIRED libcurl)
pkg_check_modules(JSONC REQUIRED json-c)
find_package(Threads REQUIRED)

include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CURL_INCLUDE_DIRS}
    ${JSONC_INCLUDE_DIRS}
)

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -O2")
set(CMAKE_C_FLAGS_DEBUG "${CMAKE_C_FLAGS_DEBUG} -g")

set(AKD_SOURCES
    src/main.c
    src/util.c
    src/config.c
    src/http.c
    src/device.c
    src/session.c
    src/api_auth.c
    src/api_game.c
    src/api_node.c
    src/md5.c
    src/accel.c
    src/socks5.c
    src/udp.c
    src/gamepic.c
    src/dns.c
    src/route.c
    src/split.c
    src/latency.c
    src/diag.c
    src/rpc.c
)

add_executable(akd ${AKD_SOURCES})

target_link_libraries(akd
    ${CURL_LIBRARIES}
    ${JSONC_LIBRARIES}
    Threads::Threads
)

install(TARGETS akd RUNTIME DESTINATION sbin)
install(DIRECTORY www/ DESTINATION share/akd/www)

message(STATUS "Building akd ${PROJECT_VERSION} for target: ${TARGET_ARCH}")
message(STATUS "C compiler: ${CMAKE_C_COMPILER}")
