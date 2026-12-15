cmake_minimum_required(VERSION 3.20)
project(untitled2)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# vcpkg orqali o'rnatilgan OpenSSL va TgBot kutubxonalarini topish
find_package(OpenSSL REQUIRED)
find_package(TgBot CONFIG REQUIRED)

add_executable(untitled2 main.cpp)

# Kutubxonalarni loyihaga ulash
target_link_libraries(untitled2 PRIVATE
        TgBot::TgBot
        OpenSSL::SSL
        OpenSSL::Crypto
)

# Windows MinGW uchun tarmoq va kriptografiya tizim kutubxonalari
if (WIN32)
    target_link_libraries(untitled2 PRIVATE ws2_32 crypt32)
endif ()