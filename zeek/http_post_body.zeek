@load base/protocols/http

module SOC_HTTP;

export {
    const max_post_body_bytes: count = 2048 &redef;

    redef record HTTP::Info += {
        post_body: string &log &optional;
    };
}

event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
{
    if ( ! is_orig || ! c?$http )
        return;

    local cur = c$http?$post_body ? c$http$post_body : "";
    if ( |cur| >= max_post_body_bytes )
        return;

    local rem = max_post_body_bytes - |cur|;
    c$http$post_body = cur + (|data| > rem ? data[0:rem] : data);
}
