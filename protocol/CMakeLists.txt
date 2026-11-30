# protocol: wire format and secure channel. Depends only on crypto.
add_library(aeschat_protocol STATIC
    src/frame.cpp
    src/message.cpp
    src/secure_channel.cpp)
add_library(aeschat::protocol ALIAS aeschat_protocol)

target_include_directories(aeschat_protocol PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>)
target_link_libraries(aeschat_protocol PUBLIC aeschat::crypto)
aeschat_set_warnings(aeschat_protocol)
