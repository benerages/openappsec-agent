link_directories(${CMAKE_BINARY_DIR}/core/shmem_ipc)

add_unit_test(
    waap_clib_ut
    "normalize_uri_ut.cc;skip_exceptions_ut.cc;http_log_secrets_ut.cc"
    "waap_clib;generic_rulebase;generic_rulebase_evaluators;ip_utilities;connkey;nginx_attachment;http_transaction_data;pm;pcre2-8;crypto"
)

# A tool for tests that prints what the engine finds in requests and in single values, see request_oracle.cc.
# It is not part of the normal build and never of the packages.
option(REQUEST_ORACLE "Build request_oracle" OFF)
if(REQUEST_ORACLE)
    add_executable(
        request_oracle
        request_oracle.cc oracle_hooks.cc oracle_decoder.cc oracle_value.cc oracle_request.cc oracle_state.cc
    )
    target_link_libraries(
        request_oracle
        # The names are those that nm shows in libwaap_clib.a. The self-test of the tool notices a wrong one.
        -Wl,--wrap=_ZN4Waap12OpenRedirect5State7collectEPKcmRKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE
        -Wl,--wrap=_ZNK14WaapAssetState5applyERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEER14Waf2ScanResultS7_b5MaybeIS5_S5_E
        -Wl,--wrap=_ZNK5Regex8hasMatchERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE
        -Wl,--wrap=pcre2_match_8
        -Wl,--start-group
        waap_clib generic_rulebase generic_rulebase_evaluators ip_utilities connkey nginx_attachment
        http_transaction_data pm pcre2-8 pcre2-posix crypto messaging report_messaging graphqlparser yajl_s xml2
        hiredis logging version debug_is report singleton environment metric event_is buffers rest config
        compression_utils z pthread dl boost_regex ${Brotli_LIBRARIES}
        -Wl,--end-group
    )
    add_test(
        NAME request_oracle_ut
        COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/request_oracle_ut.py $<TARGET_FILE:request_oracle>
    )
endif()
