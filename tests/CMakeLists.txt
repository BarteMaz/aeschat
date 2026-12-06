include(GoogleTest)

# Shared helpers (hex literals -> bytes, etc.).
add_library(aeschat_test_helpers INTERFACE)
target_include_directories(aeschat_test_helpers INTERFACE ${CMAKE_CURRENT_SOURCE_DIR})

# ---------------------------------------------------------------------------
# Core tests: everything that does NOT depend on the hand-written algorithms.
# These must always pass.
# ---------------------------------------------------------------------------
set(AESCHAT_CORE_TEST_SOURCES
    test_hex.cpp
    test_secure_key.cpp
    test_constant_time.cpp
    test_frame.cpp
    test_message.cpp)
if(AESCHAT_BUILD_CLIENT)
    list(APPEND AESCHAT_CORE_TEST_SOURCES test_commands.cpp test_key_loader.cpp)
endif()

add_executable(aeschat_core_tests ${AESCHAT_CORE_TEST_SOURCES})
target_link_libraries(aeschat_core_tests PRIVATE
    aeschat::protocol aeschat_test_helpers GTest::gtest_main)
if(AESCHAT_BUILD_CLIENT)
    target_link_libraries(aeschat_core_tests PRIVATE aeschat::client_core)
endif()
aeschat_set_warnings(aeschat_core_tests)
gtest_discover_tests(aeschat_core_tests PROPERTIES LABELS core)

# ---------------------------------------------------------------------------
# Crypto tests: official test vectors for AES, CTR, CMAC + 2AES + SecureChannel.
# They FAIL until crypto/ is implemented (the stubs throw NotImplemented).
# Run only these:   ctest --test-dir build -L crypto
# Skip them:        ctest --test-dir build -LE crypto
# ---------------------------------------------------------------------------
add_executable(aeschat_crypto_tests
    test_aes.cpp
    test_two_aes.cpp
    test_ctr.cpp
    test_cmac.cpp
    test_kdf.cpp
    test_secure_channel.cpp)
target_link_libraries(aeschat_crypto_tests PRIVATE
    aeschat::protocol aeschat_test_helpers GTest::gtest_main)
aeschat_set_warnings(aeschat_crypto_tests)
gtest_discover_tests(aeschat_crypto_tests PROPERTIES LABELS crypto)
