# Object libraries keep every owner in the executable (including wrapped
# symbols) while compiling once per ABI and instrumentation profile.
function(store_objects target)
    add_library(${target} OBJECT ${ARGN})
    guest_compile(${target} "${shroot_native_code}")
    target_compile_options(${target} PRIVATE -iquote ${src} -UNDEBUG)
    target_link_libraries(${target} PUBLIC guest-lwip guest-database m)
endfunction()

function(store_fixture name objects)
    guest_executable(${name} ${ARGN})
    guest_host_fixture(${name})
    target_link_libraries(${name} PRIVATE ${objects})
endfunction()

store_objects(fixture-inodes ${inodes})
target_compile_definitions(fixture-inodes PUBLIC MD_INODE_TESTING)

# Portable descriptors can rejoin named FIFO channels in their retained store.
store_objects(fixture-descriptors ${inodes} ${raw})
target_compile_definitions(fixture-descriptors PUBLIC MD_NO_START MD_USE_LIBC)

set(fixture_namespace_sources ${inodes} ${namespace_engine} ${mounts} ${src}/image_catalogue.c
    ${src}/elf_admission.c ${src}/elf.c ${src}/fs_client.c ${wire} ${raw})
foreach(target fixture-namespace fixture-namespace-hooks)
    store_objects(${target} ${fixture_namespace_sources})
    target_compile_definitions(${target} PUBLIC MD_NO_START MD_USE_LIBC)
    target_link_libraries(${target} PUBLIC guest-sha256)
endforeach()
target_compile_definitions(fixture-namespace-hooks PUBLIC MD_INODE_TESTING)
