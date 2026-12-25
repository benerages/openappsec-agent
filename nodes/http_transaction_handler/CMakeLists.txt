add_subdirectory(package)

link_directories(${CMAKE_BINARY_DIR}/core/shmem_ipc)
link_directories(${CMAKE_BINARY_DIR}/attachments/nginx/nginx_attachment_util)

add_executable(cp-nano-http-transaction-handler main.cc)

# The allocator of musl is slow for the many short strings of an inspection. jemalloc replaces it if it is installed.
# only the shared library: a static one would replace just some of the functions
find_library(JEMALLOC_LIBRARY NAMES libjemalloc.so)
if(JEMALLOC_LIBRARY)
	message(STATUS "HTTP transaction handler uses ${JEMALLOC_LIBRARY}")
	# nothing calls it by name, so the linker must be told to keep it
	target_link_libraries(cp-nano-http-transaction-handler -Wl,--push-state,--no-as-needed ${JEMALLOC_LIBRARY} -Wl,--pop-state)
	file(GLOB JEMALLOC_FILES "${JEMALLOC_LIBRARY}*")
	install(FILES ${JEMALLOC_FILES} DESTINATION http_transaction_handler_service/lib)
endif()

target_link_libraries(cp-nano-http-transaction-handler
	-Wl,--start-group
	${COMMON_LIBRARIES}

	graphqlparser
	xml2
	pcre2-8
	pcre2-posix
	yajl_s
	hiredis
        maxminddb

	-lshmem_ipc
	-lnginx_attachment_util

	generic_rulebase
	generic_rulebase_evaluators
	ip_utilities
        version
	signal_handler
	report_messaging

	nginx_attachment
	gradual_deployment
	http_manager_comp
	pm
	waap
	waap_clib
	reputation
	rate_limit_comp
	rate_limit_config
        ips
        keywords
	l7_access_control
	geo_location
	http_geo_filter
        ${Brotli_LIBRARIES}
	-Wl,--end-group
)

add_dependencies(cp-nano-http-transaction-handler ngen_core)

install(TARGETS cp-nano-http-transaction-handler DESTINATION bin)
install(TARGETS cp-nano-http-transaction-handler DESTINATION http_transaction_handler_service/bin)

execute_process (
	COMMAND sh -c "find /usr/lib* -name \"libpcre2-8.so*\" | awk '{printf \$0\";\"}'"
	OUTPUT_VARIABLE pcre2-8
)
install(FILES ${pcre2-8} DESTINATION http_transaction_handler_service/lib)

execute_process (
	COMMAND sh -c "find /usr/lib* -name \"libpcre2-posix.so*\" | awk '{printf \$0\";\"}'"
	OUTPUT_VARIABLE pcre2-posix
)
install(FILES ${pcre2-posix} DESTINATION http_transaction_handler_service/lib)

execute_process (
        COMMAND sh -c "find /usr/lib* -name \"libhiredis.so*\" | awk '{printf $0\";\"}'"
        OUTPUT_VARIABLE hiredis
)
install(FILES ${hiredis} DESTINATION http_transaction_handler_service/lib)

execute_process (
	COMMAND sh -c "find /usr/lib* -name \"libxml2.so*\" | awk '{printf \$0\";\"}'"
	OUTPUT_VARIABLE xml2
)
install(FILES ${xml2} DESTINATION http_transaction_handler_service/lib)

execute_process (
        COMMAND sh -c "find /usr/lib* -name \"libmaxminddb.so*\" | awk '{printf \$0\";\"}'"
        OUTPUT_VARIABLE maxminddb
)
install(FILES ${maxminddb} DESTINATION http_transaction_handler_service/lib)

execute_process (
        COMMAND sh -c "find /usr/lib* -name \"libbrotli*.so*\" | awk '{printf \$0\";\"}'"
        OUTPUT_VARIABLE brotli
)
install(FILES ${brotli} DESTINATION http_transaction_handler_service/lib)

gen_help(
	"--certs-dir <trusted ca directory>" "Path to the hosts trusted ca directory"
)

gen_package(
	install-cp-nano-service-http-transaction-handler.sh
	http_transaction_handler_service
	./install-http-transaction-handler.sh
	Check Point HTTP Transaction Handler Nano Service Version ${PACKAGE_VERSION} Install Package
)
