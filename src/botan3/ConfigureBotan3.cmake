# Experimental native Linux build only; no network access during configuration.
function(qca_configure_botan3 target)
  if(CMAKE_CROSSCOMPILING OR NOT CMAKE_SYSTEM_NAME STREQUAL "Linux"
      OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
    message(FATAL_ERROR "The experimental Botan 3 integration currently supports native Linux x86_64 only")
  endif()
  find_package(Python3 REQUIRED COMPONENTS Interpreter)
  find_package(Git REQUIRED)
  find_package(Threads REQUIRED)

  set(expected_commit "01af88c039fcfaedc418b1af4d6d3a139674e591")
  get_filename_component(source "${QCA_BOTAN3_SOURCE_DIR}" ABSOLUTE)
  if(NOT EXISTS "${source}/configure.py")
    message(FATAL_ERROR "Set QCA_BOTAN3_SOURCE_DIR to an unmodified Botan 3.14.1 Git checkout")
  endif()
  execute_process(COMMAND "${GIT_EXECUTABLE}" -C "${source}" rev-parse HEAD
    OUTPUT_VARIABLE actual_commit OUTPUT_STRIP_TRAILING_WHITESPACE
    RESULT_VARIABLE git_result)
  if(NOT git_result EQUAL 0 OR NOT actual_commit STREQUAL expected_commit)
    message(FATAL_ERROR "Expected Botan commit ${expected_commit}; got ${actual_commit}")
  endif()
  execute_process(COMMAND "${GIT_EXECUTABLE}" -C "${source}" diff --quiet HEAD
    RESULT_VARIABLE dirty)
  if(NOT dirty EQUAL 0)
    message(FATAL_ERROR "The experimental Botan source checkout must not contain tracked modifications")
  endif()

  if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set(cc gcc)
  elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    set(cc clang)
  else()
    message(FATAL_ERROR "Unsupported experimental Botan compiler: ${CMAKE_CXX_COMPILER_ID}")
  endif()

  set(output "${CMAKE_CURRENT_BINARY_DIR}/botan3-config")
  file(MAKE_DIRECTORY "${output}")
  execute_process(
    COMMAND "${Python3_EXECUTABLE}" "${source}/configure.py"
      --os=linux --cpu=x86_64 --cc=${cc} "--cc-bin=${CMAKE_CXX_COMPILER}"
      --minimized-build --enable-modules=bigint,numbertheory
      --disable-modules=locking_allocator,mp_mulx,monty_exp_avx512
      --disable-asm --build-targets=static --link-method=copy
      "--with-build-dir=${output}"
    WORKING_DIRECTORY "${output}"
    RESULT_VARIABLE configured)
  if(NOT configured EQUAL 0)
    message(FATAL_ERROR "Botan minimal configure failed: ${configured}")
  endif()

  file(READ "${output}/build/build_config.json" manifest)
  string(JSON count LENGTH "${manifest}" lib_srcs)
  math(EXPR last "${count} - 1")
  set(sources)
  set(replaced_allocator FALSE)
  foreach(index RANGE 0 ${last})
    string(JSON path GET "${manifest}" lib_srcs ${index})
    get_filename_component(path "${path}" ABSOLUTE BASE_DIR "${output}")
    if(path MATCHES "/utils/allocator\\.cpp$")
      set(replaced_allocator TRUE)
      continue()
    endif()
    if(NOT EXISTS "${path}")
      message(FATAL_ERROR "Botan manifest source missing: ${path}")
    endif()
    list(APPEND sources "${path}")
  endforeach()
  if(NOT replaced_allocator)
    message(FATAL_ERROR "Botan allocator source was not present in the manifest")
  endif()
  list(LENGTH sources n)
  message(STATUS "Experimental Botan 3 arithmetic: ${n} upstream compilation units")

  # The code is part of QCA, not a separately linked or installed Botan library.
  # Hide all symbols and rename the namespace to avoid conflicts with qca-botan.
  target_sources(${target} PRIVATE ${sources}
    "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/allocator_adapter.cpp")
  target_include_directories(${target} PRIVATE
    "${output}/build/include/public"
    "${output}/build/include/internal"
    "${output}/build/include/external")
  target_compile_definitions(${target} PRIVATE
    QCA_EXPERIMENTAL_BOTAN3 Botan=QcaEmbeddedBotan BOTAN_DLL=)
  target_link_libraries(${target} PRIVATE Threads::Threads)
  set_property(TARGET ${target} PROPERTY CXX_STANDARD 20)
  set_property(TARGET ${target} PROPERTY CXX_STANDARD_REQUIRED ON)
endfunction()
