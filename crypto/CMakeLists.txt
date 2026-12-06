# crypto: static library with ZERO external dependencies.
# AES-128, 2AES (double AES), CTR, CMAC and the KDF are written by hand (see README).
add_library(aeschat_crypto STATIC
    src/aes.cpp
    src/two_aes.cpp
    src/algorithm.cpp
    src/hex.cpp
    src/kdf.cpp)
add_library(aeschat::crypto ALIAS aeschat_crypto)

target_include_directories(aeschat_crypto PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>)
target_compile_features(aeschat_crypto PUBLIC cxx_std_23)
aeschat_set_warnings(aeschat_crypto)
