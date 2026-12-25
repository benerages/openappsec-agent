link_directories(${CMAKE_BINARY_DIR}/core/shmem_ipc)

add_unit_test(
    waap_clib_ut
    "normalize_uri_ut.cc;skip_exceptions_ut.cc;http_log_secrets_ut.cc"
    "waap_clib;generic_rulebase;generic_rulebase_evaluators;ip_utilities;connkey;nginx_attachment;http_transaction_data;pm;pcre2-8;crypto"
)
