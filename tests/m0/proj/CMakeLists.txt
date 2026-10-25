# M0 exit-test project: a static library, two executables, a generated header
# (written via tmp + rename) and an include-path shadowing hazard: demo
# compiles with -Ishadow before -Iinclude, and shadow/ starts out empty.
# other embeds the names in plugins/*.txt, globbed inside the action.
cmake_minimum_required(VERSION 3.16)
project(m0demo C)

set(GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen)
add_custom_command(
  OUTPUT ${GEN_DIR}/version.h
  COMMAND ${CMAKE_COMMAND} -E make_directory ${GEN_DIR}
  COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tools/gen_version.sh
          ${CMAKE_CURRENT_SOURCE_DIR}/VERSION ${GEN_DIR}/version.h
  DEPENDS tools/gen_version.sh VERSION)

# Depends on the directory, so Ninja reruns it when a plugin is added; the
# glob itself happens inside the action.
add_custom_command(
  OUTPUT ${GEN_DIR}/plugins.h
  COMMAND ${CMAKE_COMMAND} -E make_directory ${GEN_DIR}
  COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tools/gen_plugins.sh
          ${CMAKE_CURRENT_SOURCE_DIR}/plugins ${GEN_DIR}/plugins.h
  DEPENDS tools/gen_plugins.sh plugins)

add_library(util STATIC src/util.c src/strbuf.c)
target_include_directories(util PUBLIC include)

add_executable(demo src/main.c ${GEN_DIR}/version.h)
target_include_directories(demo PRIVATE shadow include ${GEN_DIR})
target_link_libraries(demo util)

add_executable(other src/other.c ${GEN_DIR}/plugins.h)
target_include_directories(other PRIVATE ${GEN_DIR})
target_link_libraries(other util)
