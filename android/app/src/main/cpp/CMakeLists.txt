cmake_minimum_required(VERSION 3.22.1)
project(byedpi_jni C)

add_library(byedpi SHARED
    byedpi_jni.c
    byedpi/conev.c
    byedpi/desync.c
    byedpi/extend.c
    byedpi/main.c
    byedpi/mpool.c
    byedpi/packets.c
    byedpi/proxy.c
)

target_include_directories(byedpi PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/byedpi)

target_compile_definitions(byedpi PRIVATE
    main=byedpi_main
    _DEFAULT_SOURCE
    ANDROID_APP
)

target_compile_options(byedpi PRIVATE
    -O2
    -Wno-unused-parameter
    -Wno-unused-variable
    -Wno-sign-compare
    -Wno-pointer-sign
)

target_link_options(byedpi PRIVATE
    "-Wl,-z,max-page-size=16384"
)

find_library(log-lib log)
target_link_libraries(byedpi ${log-lib})
