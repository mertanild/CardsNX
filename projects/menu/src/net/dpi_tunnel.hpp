#pragma once
#include <string>

// Discord through an ISP that reads the server name in the TLS ClientHello and cuts the
// connection (Türk Telekom: a reset right after the hello). A proxy on 127.0.0.1 in this
// process passes the connection on, with the ClientHello split into small TLS records: the
// server reads them as one, the ISP's filter doesn't. (The console's TLS is its ssl service,
// so the hello can't be changed in curl: only on its way through a socket of ours.)
namespace DpiTunnel {

// "http://127.0.0.1:<port>" for a Discord host (the proxy is started the first time), else "".
std::string ProxyFor(const std::string& host);

}  // namespace DpiTunnel
