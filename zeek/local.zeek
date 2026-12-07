@load base/protocols/conn
@load base/protocols/http
@load base/protocols/dns
@load base/protocols/ssl
@load ./http_post_body.zeek

redef DNS::ports += { 5354/udp, 5354/tcp };

redef LogAscii::use_json = T;
redef ignore_checksums = T;
