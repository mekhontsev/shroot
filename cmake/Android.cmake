# Common target for NDK cross builds and on-device Termux Clang. Packaging
# (e.g. the Termux prefix) and optional tools are separate consumer choices.
set(ANDROID_ABI arm64-v8a CACHE STRING "Android target ABI")
set(ANDROID_PLATFORM android-30 CACHE STRING "NDK target platform")
set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type")
