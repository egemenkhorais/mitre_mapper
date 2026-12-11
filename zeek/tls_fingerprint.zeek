@load base/protocols/ssl

module TLSFP;

export {
    type ClientHelloFP: record {
        version: count &default=0;
        tls_ver_str: string &default="0000";
        ciphers: vector of count &default=vector();
        extensions: vector of count &default=vector();
        curves: vector of count &default=vector();
        ec_formats: vector of count &default=vector();
        alpn: string &default="00";
        has_sni: bool &default=F;
    };
}

redef record SSL::Info += {
    ja3: string &log &optional;
    ja4: string &log &optional;
};

redef record connection += {
    tls_fp: ClientHelloFP &optional;
};

const GREASE: set[count] = {
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a,
    0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
    0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
};

function _join_counts(vals: vector of count): string
{
    local parts: vector of string = vector();
    for ( i, v in vals )
        parts += cat(v);
    return join_string_vec(parts, "-");
}

function _join_hex4(vals: vector of count): string
{
    local sorted_vals: vector of count = copy(vals);
    sort(sorted_vals);
    local parts: vector of string = vector();
    for ( i, v in sorted_vals )
        parts += fmt("%04x", v);
    return join_string_vec(parts, ",");
}

function _update_fp(c: connection)
{
    if ( ! c?$tls_fp || ! c?$ssl )
        return;

    local fp = c$tls_fp;
    local ja3_raw = fmt(
        "%d,%s,%s,%s,%s",
        fp$version,
        _join_counts(fp$ciphers),
        _join_counts(fp$extensions),
        _join_counts(fp$curves),
        _join_counts(fp$ec_formats)
    );
    c$ssl$ja3 = md5_hash(ja3_raw);

    local sni_flag = fp$has_sni ? "d" : "i";
    local c_count = |fp$ciphers| > 99 ? 99 : |fp$ciphers|;
    local e_count = |fp$extensions| > 99 ? 99 : |fp$extensions|;
    local c_hash = sha256_hash(_join_hex4(fp$ciphers))[0:12];
    local e_hash = sha256_hash(_join_hex4(fp$extensions))[0:12];

    c$ssl$ja4 = fmt("t%s%s%02d%02d%s_%s_%s", fp$tls_ver_str, sni_flag, c_count, e_count, fp$alpn, c_hash, e_hash);
}

function _ensure_fp(c: connection): ClientHelloFP
{
    if ( ! c?$tls_fp )
        c$tls_fp = ClientHelloFP();
    return c$tls_fp;
}

event ssl_client_hello(c: connection, version: count, record_version: count, possible_ts: time, client_random: string, session_id: string, ciphers: index_vec, comp_methods: index_vec) &priority=0
{
    local fp = _ensure_fp(c);
    fp$version = version;
    if ( version == 0x0304 )
        fp$tls_ver_str = "13";
    else if ( version == 0x0303 )
        fp$tls_ver_str = "12";
    else if ( version == 0x0302 )
        fp$tls_ver_str = "11";
    else if ( version == 0x0301 )
        fp$tls_ver_str = "10";
    else
        fp$tls_ver_str = "00";

    fp$ciphers = vector();
    for ( i, cs in ciphers )
    {
        if ( cs !in GREASE )
            fp$ciphers += cs;
    }
    _update_fp(c);
}

event ssl_extension(c: connection, is_client: bool, code: count, val: string) &priority=0
{
    if ( ! is_client || code in GREASE )
        return;
    local fp = _ensure_fp(c);
    fp$extensions += code;
    _update_fp(c);
}

event ssl_extension_elliptic_curves(c: connection, is_client: bool, curves: index_vec) &priority=0
{
    if ( ! is_client )
        return;
    local fp = _ensure_fp(c);
    fp$curves = vector();
    for ( i, cv in curves )
    {
        if ( cv !in GREASE )
            fp$curves += cv;
    }
    _update_fp(c);
}

event ssl_extension_ec_point_formats(c: connection, is_client: bool, point_formats: index_vec) &priority=0
{
    if ( ! is_client )
        return;
    local fp = _ensure_fp(c);
    fp$ec_formats = vector();
    for ( i, pf in point_formats )
        fp$ec_formats += pf;
    _update_fp(c);
}

event ssl_extension_server_name(c: connection, is_client: bool, names: string_vec) &priority=0
{
    if ( ! is_client )
        return;
    local fp = _ensure_fp(c);
    if ( |names| > 0 )
        fp$has_sni = T;
    _update_fp(c);
}

event ssl_extension_application_layer_protocol_negotiation(c: connection, is_client: bool, protocols: string_vec) &priority=0
{
    if ( ! is_client || |protocols| == 0 )
        return;
    local fp = _ensure_fp(c);
    local p0 = protocols[0];
    if ( |p0| >= 2 )
        fp$alpn = fmt("%s%s", p0[0], p0[|p0| - 1]);
    else if ( |p0| == 1 )
        fp$alpn = fmt("%s0", p0[0]);
    _update_fp(c);
}

event ssl_extension_supported_versions(c: connection, is_client: bool, versions: index_vec) &priority=0
{
    if ( ! is_client )
        return;
    local fp = _ensure_fp(c);
    for ( i, v in versions )
    {
        if ( v == 0x0304 )
        {
            fp$tls_ver_str = "13";
            break;
        }
    }
    _update_fp(c);
}
