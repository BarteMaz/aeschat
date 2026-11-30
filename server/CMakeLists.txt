find_package(Threads REQUIRED)

add_executable(aeschat-server
    main.cpp
    server.cpp
    session.cpp)

target_link_libraries(aeschat-server PRIVATE
    aeschat::protocol
    Boost::headers
    Boost::program_options
    Threads::Threads)
target_compile_definitions(aeschat-server PRIVATE AESCHAT_VERSION="${AESCHAT_VERSION}")
aeschat_set_warnings(aeschat-server)

install(TARGETS aeschat-server RUNTIME DESTINATION bin)
