cmake_minimum_required(VERSION 3.5)

# compute_consumer: a consumer of duckdb-ext-common's secret_compute that knows nothing of tresor, for tresor's tests
# only (specs/048) - as mssql-extension consumes it. Built, never linked (like tresor, loaded by build path), so a
# call crosses two images; never shipped.
set(TARGET_NAME compute_consumer)
set(EXTENSION_NAME ${TARGET_NAME}_extension)
set(LOADABLE_EXTENSION_NAME ${TARGET_NAME}_loadable_extension)

project(${TARGET_NAME})

set(CMAKE_CXX_STANDARD "17" CACHE STRING "C++ standard to enforce")
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include_directories(src/include ${CMAKE_CURRENT_LIST_DIR}/../../../duckdb-ext-common/contracts)

build_static_extension(${TARGET_NAME} src/compute_consumer_extension.cpp)
build_loadable_extension(${TARGET_NAME} " " src/compute_consumer_extension.cpp)

install(
  TARGETS ${EXTENSION_NAME}
  EXPORT "${DUCKDB_EXPORT_SET}"
  LIBRARY DESTINATION "${INSTALL_LIB_DIR}"
  ARCHIVE DESTINATION "${INSTALL_LIB_DIR}")
