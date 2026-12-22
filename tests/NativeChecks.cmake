# Component assertions remain in their existing C fixtures. CTest owns only
# invocation, isolation and failure bounds, independently of Android transports.
option(SHROOT_CROSS_TEST_MANIFEST "Register target tests for execution on an external host" OFF)
if(CMAKE_CROSSCOMPILING AND NOT SHROOT_CROSS_TEST_MANIFEST)
    return()
endif()
find_package(Python3 COMPONENTS Interpreter REQUIRED)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/list_unittests.py")
add_test(NAME fixture_contracts COMMAND "${Python3_EXECUTABLE}" -m unittest discover
    -s "${CMAKE_CURRENT_SOURCE_DIR}/tests/unit")
set_tests_properties(fixture_contracts PROPERTIES LABELS transport TIMEOUT 120)
set(component_runner "${CMAKE_CURRENT_SOURCE_DIR}/tests/run_component.py")
find_program(SHROOT_HERD7 herd7)
if(SHROOT_HERD7)
    add_test(NAME model_exchange_ordering COMMAND "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_exchange_ordering.py" --herd "${SHROOT_HERD7}")
    set_tests_properties(model_exchange_ordering PROPERTIES LABELS model TIMEOUT 100)
endif()
add_custom_target(shroot-check-fixtures DEPENDS
    shroot-cli test_client test_client_worker test_client_integration client-guest
    bootstrap supervisor run service image resource_guest mount_api_guest readiness_guest cooperative_guest guest_policy signal_shadow
    test_database test_image_registry test_host_policy
    archive-audit-fixtures)
function(shroot_component name target)
    cmake_parse_arguments(PARSE_ARGV 2 fixture "" "WATCHDOG" "")
    if(NOT DEFINED fixture_WATCHDOG)
        set(fixture_WATCHDOG 90)
    endif()
    # Let the component runner report the failure and reap its group first.
    math(EXPR outer_watchdog "${fixture_WATCHDOG} + 10")
    add_dependencies(shroot-check-fixtures ${target})
    add_test(NAME component_${name} COMMAND "${Python3_EXECUTABLE}" "${component_runner}"
        --timeout ${fixture_WATCHDOG} -- $<TARGET_FILE:${target}> ${fixture_UNPARSED_ARGUMENTS})
    set_tests_properties(component_${name} PROPERTIES LABELS component TIMEOUT ${outer_watchdog})
endfunction()
foreach(name socket_routes host_open process_limits task_status guardian pid_namespace mapping_reader
        task_memory received_fds netlink_attributes directory_record interception_memory
        interception_buffers adapter_buffer input_devices input_uinput render_device launch_registry
        native_mounts binfmt_rule cooperative_native exchange_model guest_copy freestanding_memory
        signal_delivery seccomp_policy image_arguments argument_vector
        open_job robust_futex)
    shroot_component(${name} test_${name})
endforeach()
shroot_component(svc_chain_reuse test_svc_patch --chain-reuse)
shroot_component(svc_payload test_svc_patch --payload)
foreach(group frame alias native kernel)
    shroot_component(svc_machine_signal_${group} test_svc_machine_signal --group ${group})
endforeach()
foreach(name event_signal pending task_wait task_quiesce fuse_transport supervisor_state file_metadata fd_filter_remote)
    shroot_component(${name} ${name})
endforeach()
foreach(case filters cursors races events epoll weak readiness)
    shroot_component(control_event_${case} control_event --case ${case})
endforeach()
shroot_component(task_wait_idle task_wait_live --idle)
shroot_component(task_wait_small task_wait_live --small)
shroot_component(task_wait_live task_wait_live --live)
shroot_component(task_wait_cancel task_wait_live --cancel)
shroot_component(kernel_baseline kernel_baseline)
shroot_component(capabilities capabilities $<TARGET_FILE:supervisor> $<TARGET_FILE:bootstrap>)
shroot_component(fd_range test_fd_range)
shroot_component(pair_receipt test_pair_receipt)
shroot_component(fd_inbox test_fd_inbox)
shroot_component(task_helper_reap task_helper_fd @WORK@ --reap)
function(shroot_guest_resource name case)
    add_test(NAME guest_${name} COMMAND "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_resources.py" "${CMAKE_CURRENT_BINARY_DIR}"
        --executor local --case "${case}" ${ARGN})
    set_tests_properties(guest_${name} PROPERTIES LABELS integration TIMEOUT 180)
endfunction()
foreach(group table birth shared publication)
    shroot_guest_resource(fd_range_${group} fd-range --range-group ${group})
endforeach()
shroot_guest_resource(native_name_events native-name-events)
shroot_guest_resource(watch_registration watch-registration)
shroot_guest_resource(devpts devpts)
shroot_guest_resource(pid_namespace pid-namespace)
shroot_guest_resource(device_binds device-binds)
shroot_guest_resource(proc_fifo_names proc-fifo-names)
shroot_guest_resource(descriptor_metadata descriptor-metadata)
shroot_guest_resource(memfd_views memfd-views)
shroot_guest_resource(mount_capacity mount-capacity)
shroot_guest_resource(mqueue mqueue)
shroot_guest_resource(cgroup_bpf cgroup-bpf)
add_dependencies(shroot-check-fixtures test_input_guest kmsg_guest)
shroot_guest_resource(input_session input-session)
shroot_guest_resource(kmsg kmsg)
shroot_guest_resource(fs_export fs-export)
shroot_component(ipc_io_job ipc_io_job)
add_dependencies(shroot-check-fixtures ipc_credentials_guest)
add_dependencies(shroot-check-fixtures host_sockets)
add_test(NAME host_sockets COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_host_sockets.py" "${CMAKE_CURRENT_BINARY_DIR}")
set_tests_properties(host_sockets PROPERTIES LABELS integration TIMEOUT 180)
shroot_guest_resource(ipc_paths ipc-paths)
add_dependencies(shroot-check-fixtures wait_guest)
shroot_guest_resource(wait_fast_paths wait-fast-paths)
# A directory guest can reach clone without prior image or FD capture.
add_dependencies(shroot-check-fixtures clone3_guest)
shroot_component(birth_exit supervisor --user 0:0 $<TARGET_FILE:bootstrap>
    $<TARGET_FILE_DIR:clone3_guest> /$<TARGET_FILE_NAME:clone3_guest> --birth-exit)
function(shroot_guest_policy name)
    add_test(NAME guest_${name} COMMAND "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_guest_policy.py" --build "${CMAKE_CURRENT_BINARY_DIR}"
        --executor local --scratch ${ARGN})
    set_tests_properties(guest_${name} PROPERTIES LABELS integration TIMEOUT 180)
endfunction()
shroot_guest_policy(optional_abis --case clone-fallback --case optional-native-calls)
shroot_guest_policy(process_oom --case oom-sharing --case oom-policy)
shroot_guest_policy(proc_dumpability --case dumpability)
shroot_component(fs_worker fs_dispatch --worker-pause @WORK@/store)
shroot_component(fs_buffers fs_dispatch --buffers @WORK@/store)
shroot_component(fs_anchor test_mounts --fs-anchor @WORK@/anchor)
shroot_component(fs_control test_mounts --fs-control @WORK@/control)
shroot_component(cgroup_cpu_sampling test_mounts --cgroup-cpu-sampling @WORK@/cgroup)
shroot_component(mount_lifetimes test_mounts --mount-lifetimes @WORK@/mounts)
shroot_component(mount_graph_stores test_mounts --mount-graph-stores @WORK@/stores)
shroot_component(mount_table_policy test_mounts --mount-table-policy @WORK@/tables)
shroot_component(network_resolver test_mounts --network-resolver @WORK@/resolver)
shroot_component(ipc_origin_admission fs_dispatch --ipc-origin-admission @WORK@/store)
shroot_component(broker_identity fs_dispatch --broker-identity @WORK@/store)
shroot_component(managed_proc_pins fs_dispatch --managed-proc-pins @WORK@/proc-pins)
shroot_component(provider_directory fs_dispatch --provider-directory @WORK@/directory)
add_dependencies(shroot-check-fixtures test_signal_checkpoint)
add_test(NAME component_signal_checkpoint COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_signal_checkpoint.py" "${CMAKE_CURRENT_BINARY_DIR}" --executor local --mode controls)
set_tests_properties(component_signal_checkpoint PROPERTIES LABELS component TIMEOUT 100)
add_test(NAME benchmark_signal_checkpoint COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_signal_checkpoint.py" "${CMAKE_CURRENT_BINARY_DIR}" --executor local --mode benchmark)
set_tests_properties(benchmark_signal_checkpoint PROPERTIES LABELS benchmark TIMEOUT 100 RUN_SERIAL TRUE)
shroot_component(lwip_context test_lwip_context)
add_test(NAME component_os_info COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_os_info.py" "${CMAKE_CURRENT_BINARY_DIR}")
set_tests_properties(component_os_info PROPERTIES LABELS integration TIMEOUT 30)
foreach(case signals uts mapping ipc registry network route route-lifetimes socket-filter ethernet
        tc multicast nft launch private-loopback ipv6 tun ownership)
    shroot_component(task_resources_${case} test_task_resources --case ${case})
endforeach()
shroot_component(task_resources_endpoint test_task_resources WATCHDOG 180 --case endpoint)
foreach(mode exit kill exec exec-fault exec-real-first exec-private-first exec-directed
        subreaper-exit subreaper-kill subreaper-ignore subreaper-nochildwait
        subreaper-readers subreaper-readers-kill subreaper-reader-reap)
    shroot_component(robust_futex_${mode} test_robust_futex --native ${mode})
endforeach()
shroot_component(elf test_elf @WORK@/elf)
shroot_component(paths test_paths @WORK@)
shroot_component(openat2 test_openat2 @WORK@)
shroot_component(process_context test_process_context @WORK@/files)
foreach(mode native adapter)
    shroot_component(sockets_${mode} prepared_sockets-test ${mode} @WORK@)
endforeach()
set_property(TARGET prepared_command-test prepared_await-exit PROPERTY EXCLUDE_FROM_ALL FALSE)
shroot_component(command prepared_command-test @WORK@/images)
shroot_component(completion prepared_await-exit --check)
shroot_component(watch_store watch_store @WORK@/store)
shroot_component(watch_queue watch_queue)
shroot_component(rpc test_rpc WATCHDOG 180 @WORK@/rpc)
shroot_component(service_entry test_rpc --service-entry $<TARGET_FILE:service> @WORK@/store)
shroot_component(rpc_directory_cursor test_rpc --directory-cursor)
shroot_component(rpc_cursor_confirmation test_rpc --cursor-confirmation @WORK@/rpc)
shroot_component(rpc_reply_framing test_rpc --reply-framing)
foreach(case namespace ownership native paths metadata recovery)
    shroot_component(inodes_${case} test_inodes @WORK@/store --case ${case})
endforeach()
foreach(name schema snapshot image_layer durability native_leaf publication import credentials)
    shroot_component(${name} test_${name} @WORK@/store)
endforeach()
function(shroot_unittests name)
    set(source "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_${name}.py")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${source}")
    execute_process(COMMAND "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/list_unittests.py" "${source}"
        OUTPUT_VARIABLE cases OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
    if(NOT cases)
        message(FATAL_ERROR "No unittest cases found in ${source}")
    endif()
    string(REPLACE "\n" ";" cases "${cases}")
    foreach(case IN LISTS cases)
        add_test(NAME ${name}_${case} COMMAND "${Python3_EXECUTABLE}" "${source}"
            "${CMAKE_CURRENT_BINARY_DIR}" "${case}" -v)
        set_tests_properties(${name}_${case} PROPERTIES LABELS integration TIMEOUT 180)
    endforeach()
endfunction()
shroot_unittests(library)
shroot_unittests(oci)
set_tests_properties(oci_Images.test_pool_large_tree_cleanup_keeps_live_local_backings
    PROPERTIES TIMEOUT 360)
set(client_cases api cli attachments lifetime network)
foreach(case IN ITEMS ${client_cases} filter_budget network_inbox)
    add_test(NAME client_runtime_${case} COMMAND "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_client_runtime.py" "${CMAKE_CURRENT_BINARY_DIR}" --case ${case})
    set_tests_properties(client_runtime_${case} PROPERTIES LABELS integration TIMEOUT 180)
endforeach()
# Four independent launches under filter pressure, plus store setup and cleanup.
set_tests_properties(client_runtime_filter_budget PROPERTIES TIMEOUT 1020)
add_test(NAME registry COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_registry.py" "${CMAKE_CURRENT_BINARY_DIR}")
set_tests_properties(registry PROPERTIES LABELS integration TIMEOUT 180)
add_test(NAME external_folders COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_external_folders.py" "${CMAKE_CURRENT_BINARY_DIR}")
set_tests_properties(external_folders PROPERTIES LABELS integration TIMEOUT 180)
foreach(name host_integration local_executor)
    add_test(NAME ${name} COMMAND "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_${name}.py")
    set_tests_properties(${name} PROPERTIES LABELS transport TIMEOUT 60)
endforeach()
foreach(name bundle_layout lwip_prepare)
    add_test(NAME ${name} COMMAND "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_${name}.py")
    set_tests_properties(${name} PROPERTIES LABELS packaging TIMEOUT 60)
endforeach()
# Each profile runs both entry modes. Give independent workloads their own
# result and watchdog instead of charging later profiles for earlier runs.
foreach(profile native linux-5.15)
    add_test(NAME native_suite_${profile} COMMAND "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_native_suite.py" "${CMAKE_CURRENT_BINARY_DIR}"
        --kernel-profile "${profile}")
    set_tests_properties(native_suite_${profile} PROPERTIES LABELS integration TIMEOUT 960)
endforeach()
add_dependencies(shroot-check-fixtures debugger_guest watch_guest test_signal_delivery test_svc_machine_signal test_svc_mapping service_runtime)
add_dependencies(shroot-check-fixtures test_fixture_terminal)
add_test(NAME fixture_terminal COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_fixture_terminal.py" $<TARGET_FILE:test_fixture_terminal>)
set_tests_properties(fixture_terminal PROPERTIES LABELS transport TIMEOUT 30)
set(nested_runner "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_nested_runtime.py")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${nested_runner}")
execute_process(COMMAND "${Python3_EXECUTABLE}" "${nested_runner}"
    "${CMAKE_CURRENT_BINARY_DIR}" --list-scenarios
    OUTPUT_VARIABLE debugger_cases OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
if(NOT debugger_cases)
    message(FATAL_ERROR "No nested debugger cases found")
endif()
string(REPLACE "\n" ";" debugger_cases "${debugger_cases}")
foreach(entry 0 1)
    foreach(case IN LISTS debugger_cases)
        string(REPLACE ":" "_" name "${case}")
        add_test(NAME nested_debugger_${entry}_${name} COMMAND "${Python3_EXECUTABLE}"
            "${nested_runner}" "${CMAKE_CURRENT_BINARY_DIR}" --case debugger --entry ${entry} --scenario "${case}")
        set_tests_properties(nested_debugger_${entry}_${name} PROPERTIES LABELS integration TIMEOUT 180)
    endforeach()
endforeach()
foreach(case signals mappings waits nested)
    if(case STREQUAL "nested")
        add_test(NAME nested_nested COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_nested_runtime.py" "${CMAKE_CURRENT_BINARY_DIR}" --case nested)
        set_tests_properties(nested_nested PROPERTIES LABELS "integration;recursive" TIMEOUT 180)
    else()
        foreach(entry 0 1)
            add_test(NAME nested_${case}_${entry} COMMAND "${Python3_EXECUTABLE}"
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_nested_runtime.py" "${CMAKE_CURRENT_BINARY_DIR}"
                --case ${case} --entry ${entry})
            set_tests_properties(nested_${case}_${entry} PROPERTIES LABELS integration TIMEOUT 360)
        endforeach()
    endif()
endforeach()
add_test(NAME nested_waits_l2 COMMAND "${Python3_EXECUTABLE}"
    "${nested_runner}" "${CMAKE_CURRENT_BINARY_DIR}" --case waits --depth 2)
set_tests_properties(nested_waits_l2 PROPERTIES LABELS "integration;recursive" TIMEOUT 360)
if(SHROOT_STATIC_RUNTIME AND SHROOT_SQLITE STREQUAL "bundled")
    foreach(case IN LISTS client_cases)
        add_test(NAME bundle_${case} COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_bundle.py" "${CMAKE_CURRENT_BINARY_DIR}"
            --case ${case} --cmake "${CMAKE_COMMAND}" --readelf "${CMAKE_READELF}")
        set_tests_properties(bundle_${case} PROPERTIES LABELS integration TIMEOUT 240)
    endforeach()
endif()
