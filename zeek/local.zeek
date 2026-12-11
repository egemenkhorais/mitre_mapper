@load base/protocols/conn
@load base/protocols/http
@load base/protocols/dns
@load base/protocols/ssl
@load base/protocols/ssh
@load base/protocols/smb
@load base/protocols/krb
@load base/protocols/rdp
@load policy/protocols/ssl/validate-certs
@load ./http_post_body.zeek
@load ./tls_fingerprint.zeek
@load ./arp_monitor.zeek

redef DNS::ports += { 5354/udp, 5354/tcp };

redef LogAscii::use_json = T;
redef ignore_checksums = T;
