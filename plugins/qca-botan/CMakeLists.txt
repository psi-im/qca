if(WITH_botan_PLUGIN STREQUAL "yes")
  find_package(PkgConfig REQUIRED)
else()
  find_package(PkgConfig QUIET)
endif()
if(NOT PKG_CONFIG_FOUND)
  disable_plugin("botan")
  return()
endif()

pkg_check_modules(BOTAN3 QUIET IMPORTED_TARGET botan-3)
if(WITH_botan_PLUGIN STREQUAL "yes" AND NOT BOTAN3_FOUND)
  message(FATAL_ERROR "The optional qca-botan provider requires Botan 3 (botan-3.pc)")
endif()

if(BOTAN3_FOUND)
  enable_plugin("botan")

  set(QCA_BOTAN_SOURCES qca-botan.cpp)
  add_library(qca-botan ${PLUGIN_TYPE} ${QCA_BOTAN_SOURCES})

  set_target_properties(qca-botan PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF)

  if(APPLE AND ${PLUGIN_TYPE} STREQUAL "MODULE")
    set_property(TARGET qca-botan  PROPERTY SUFFIX ".dylib")
  endif()

  target_link_libraries(qca-botan Qt${QT_MAJOR_VERSION}::Core ${QCA_LIB_NAME} PkgConfig::BOTAN3)

  if(NOT DEVELOPER_MODE)
    install(TARGETS qca-botan
            LIBRARY DESTINATION "${QCA_CRYPTO_INSTALL_DIR}"
            ARCHIVE DESTINATION "${QCA_CRYPTO_INSTALL_DIR}"
            RUNTIME DESTINATION "${QCA_CRYPTO_INSTALL_DIR}")

    install_pdb(qca-botan ${QCA_CRYPTO_INSTALL_DIR})
  endif()

else()
  disable_plugin("botan")
endif()
