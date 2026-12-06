#include "net/dpi_tunnel.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <mutex>
#include <thread>

namespace DpiTunnel {
namespace {

constexpr size_t kRecord = 64; // bytes of the hello per record (the name then spans several)

std::mutex g_mu;
int g_port = 0; // 0: not listening (not started, or its socket died with a socketExit)

bool sendAll(int fd, const char* p, size_t n) {
    while (n) {
        const ssize_t w = send(fd, p, n, 0);
        if (w <= 0) return false;
        p += w;
        n -= static_cast<size_t>(w);
    }
    return true;
}

bool recvAll(int fd, char* p, size_t n) {
    while (n) {
        const ssize_t r = recv(fd, p, n, 0);
        if (r <= 0) return false;
        p += r;
        n -= static_cast<size_t>(r);
    }
    return true;
}

int dial(const std::string& host, const std::string& port) {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0 || !res) return -1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd >= 0 && connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

// The client's first TLS record (its ClientHello), sent on as records of kRecord bytes.
bool sendHelloSplit(int from, int to) {
    unsigned char hdr[5];
    if (!recvAll(from, reinterpret_cast<char*>(hdr), sizeof hdr)) return false;
    const size_t len = static_cast<size_t>(hdr[3]) << 8 | hdr[4];
    std::string body(len, '\0');
    if (!recvAll(from, body.data(), len)) return false;
    std::string out;
    for (size_t i = 0; i < len; i += kRecord) {
        const size_t n = std::min(kRecord, len - i);
        out.append(reinterpret_cast<const char*>(hdr), 3); // type and version, as the client's
        out += static_cast<char>(n >> 8);
        out += static_cast<char>(n & 0xFF);
        out.append(body, i, n);
    }
    return sendAll(to, out.data(), out.size());
}

void relay(int a, int b) {
    char buf[16384];
    pollfd p[2] = {{a, POLLIN, 0}, {b, POLLIN, 0}};
    while (poll(p, 2, -1) > 0) {
        for (int i = 0; i < 2; ++i) {
            if (!(p[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            const ssize_t n = recv(p[i].fd, buf, sizeof buf, 0);
            if (n <= 0 || !sendAll(p[1 - i].fd, buf, static_cast<size_t>(n))) return;
        }
    }
}

// One connection from curl: "CONNECT host:port HTTP/1.1", then the TLS bytes both ways.
void serve(int client) {
    std::string req;
    char c;
    while (req.size() < 4096 && req.find("\r\n\r\n") == std::string::npos && recv(client, &c, 1, 0) == 1) req += c;
    int up = -1;
    const size_t start = 8; // "CONNECT "
    const size_t end = req.find(' ', start);
    const size_t colon = end == std::string::npos ? std::string::npos : req.rfind(':', end);
    if (req.rfind("CONNECT ", 0) == 0 && colon != std::string::npos && colon > start)
        up = dial(req.substr(start, colon - start), req.substr(colon + 1, end - colon - 1));
    static const char kOk[] = "HTTP/1.1 200 Connection established\r\n\r\n";
    static const char kBad[] = "HTTP/1.1 502 Bad Gateway\r\n\r\n";
    if (up < 0) {
        sendAll(client, kBad, sizeof kBad - 1);
    } else {
        if (sendAll(client, kOk, sizeof kOk - 1) && sendHelloSplit(client, up)) relay(client, up);
        close(up);
    }
    close(client);
}

bool endsWith(const std::string& s, const char* suffix) {
    const std::string x(suffix);
    return s.size() >= x.size() && s.compare(s.size() - x.size(), x.size(), x) == 0
        && (s.size() == x.size() || s[s.size() - x.size() - 1] == '.');
}

}  // namespace

std::string ProxyFor(const std::string& host) {
    if (!endsWith(host, "discord.com") && !endsWith(host, "discord.gg") && !endsWith(host, "discordapp.com")
        && !endsWith(host, "discordapp.net"))
        return {};
    std::lock_guard<std::mutex> lk(g_mu);
    if (!g_port) {
        const int fd = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = inet_addr("127.0.0.1"); // (libnx has no INADDR_LOOPBACK)
        socklen_t alen = sizeof a;
        if (fd < 0 || bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 || listen(fd, 16) != 0
            || getsockname(fd, reinterpret_cast<sockaddr*>(&a), &alen) != 0) {
            if (fd >= 0) close(fd);
            return {}; // straight to Discord, then
        }
        g_port = ntohs(a.sin_port);
        std::thread([fd] {
            for (;;) {
                const int client = accept(fd, nullptr, nullptr);
                if (client < 0) break; // sockets went away: start again on the next request
                std::thread(serve, client).detach();
            }
            close(fd);
            std::lock_guard<std::mutex> lk(g_mu);
            g_port = 0;
        }).detach();
    }
    return "http://127.0.0.1:" + std::to_string(g_port);
}

}  // namespace DpiTunnel
