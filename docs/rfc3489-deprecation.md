# Classic STUN support removed

RFC 3489 requests without the STUN magic cookie are no longer supported.
The `--rfc3489-compatibility` option and the `old_stun_*` client APIs have been removed.
Clients must use RFC 5389 or RFC 8489 STUN messages.

`--stun-backward-compatibility` still adds MAPPED-ADDRESS alongside
XOR-MAPPED-ADDRESS in modern Binding responses. It does not enable classic STUN.

The raw Binding response builder no longer takes the obsolete cookie and
classic-format arguments. Callers of `stun_set_binding_response_str` must
remove those two arguments.
