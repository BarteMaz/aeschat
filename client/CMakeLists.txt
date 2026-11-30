find_package(Threads REQUIRED)

# Client logic that does not touch the terminal (command parsing, key loading),
# kept in a separate library so that it can be unit-tested.
add_library(aeschat_client_core STATIC
    commands.cpp
    key_loader.cpp)
add_library(aeschat::client_core ALIAS aeschat_client_core)
target_include_directories(aeschat_client_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(aeschat_client_core PUBLIC aeschat::crypto)
aeschat_set_warnings(aeschat_client_core)

add_executable(aeschat-client
    main.cpp
    connection.cpp
    ui.cpp)

target_link_libraries(aeschat-client PRIVATE
    aeschat::client_core
    aeschat::protocol
    ftxui::screen
    ftxui::dom
    ftxui::component
    Boost::headers
    Boost::program_options
    Threads::Threads)
target_compile_definitions(aeschat-client PRIVATE AESCHAT_VERSION="${AESCHAT_VERSION}")
aeschat_set_warnings(aeschat-client)

install(TARGETS aeschat-client RUNTIME DESTINATION bin)
