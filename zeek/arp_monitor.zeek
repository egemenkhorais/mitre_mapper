module ARPMon;

export {
    redef enum Log::ID += { LOG };

    type Info: record {
        ts: time &log;
        event_type: string &log;
        spa: addr &log &optional;
        sha: string &log &optional;
        tpa: addr &log &optional;
        tha: string &log &optional;
        mac_src: string &log &optional;
        mac_dst: string &log &optional;
        explanation: string &log &optional;
    };
}

event zeek_init() &priority=5
{
    Log::create_stream(ARPMon::LOG, [$columns=Info, $path="arp"]);
}

event arp_reply(mac_src: string, mac_dst: string, SPA: addr, SHA: string, TPA: addr, THA: string)
{
    Log::write(ARPMon::LOG, [
        $ts=network_time(),
        $event_type="arp_reply",
        $spa=SPA,
        $sha=SHA,
        $tpa=TPA,
        $tha=THA,
        $mac_src=mac_src,
        $mac_dst=mac_dst,
    ]);
}

event bad_arp(SPA: addr, SHA: string, TPA: addr, THA: string, explanation: string)
{
    Log::write(ARPMon::LOG, [
        $ts=network_time(),
        $event_type="bad_arp",
        $spa=SPA,
        $sha=SHA,
        $tpa=TPA,
        $tha=THA,
        $explanation=explanation,
    ]);
}
