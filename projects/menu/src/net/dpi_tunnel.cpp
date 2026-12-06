#include "net/dpi_tunnel.hpp"

#include "core/BackgroundThread.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <mutex>
#include <vector>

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

// Sends `hello` (the client's first TLS record, whole) on as records of kRecord bytes.
bool sendSplit(int to, const std::string& hello) {
    const size_t len = hello.size() - 5;
    std::string out;
    for (size_t i = 0; i < len; i += kRecord) {
        const size_t n = std::min(kRecord, len - i);
        out.append(hello, 0, 3); // type and version, as the client's
        out += static_cast<char>(n >> 8);
        out += static_cast<char>(n & 0xFF);
        out.append(hello, 5 + i, n);
    }
    return sendAll(to, out.data(), out.size());
}

// One connection from curl: "CONNECT host:port HTTP/1.1", the ClientHello, then bytes both ways.
struct Conn {
    int down;      // curl's side
    int up = -1;   // Discord's
    int stage = 0; // 0: the CONNECT request, 1: the hello, 2: relaying
    std::string in;
    bool dead = false;
};

// What arrived from curl: false when the connection is over.
bool fromCurl(Conn& c, const char* data, size_t n) {
    if (c.stage == 2) return sendAll(c.up, data, n);
    c.in.append(data, n);
    if (c.stage == 0) {
        const size_t head = c.in.find("\r\n\r\n");
        if (head == std::string::npos) return c.in.size() < 4096;
        const size_t start = 8; // "CONNECT "
        const size_t end = c.in.find(' ', start);
        const size_t colon = end == std::string::npos ? std::string::npos : c.in.rfind(':', end);
        if (c.in.rfind("CONNECT ", 0) == 0 && colon != std::string::npos && colon > start)
            c.up = dial(c.in.substr(start, colon - start), c.in.substr(colon + 1, end - colon - 1));
        static const char kOk[] = "HTTP/1.1 200 Connection established\r\n\r\n";
        static const char kBad[] = "HTTP/1.1 502 Bad Gateway\r\n\r\n";
        if (c.up < 0) {
            sendAll(c.down, kBad, sizeof kBad - 1);
            return false;
        }
        if (!sendAll(c.down, kOk, sizeof kOk - 1)) return false;
        c.in.erase(0, head + 4);
        c.stage = 1;
    }
    if (c.in.size() < 5) return true;
    const size_t whole = 5 + (static_cast<size_t>(static_cast<unsigned char>(c.in[3])) << 8
                              | static_cast<unsigned char>(c.in[4]));
    if (c.in.size() < whole) return true;
    c.stage = 2;
    const bool ok = (c.in[0] == 0x16 ? sendSplit(c.up, c.in.substr(0, whole))
                                     : sendAll(c.up, c.in.data(), whole))
                 && sendAll(c.up, c.in.data() + whole, c.in.size() - whole);
    c.in.clear();
    return ok;
}

// All the connections on one thread (HOME has 6 BSD sessions, and each blocking call holds one;
// libnx can't detach a std::thread either: core/BackgroundThread.hpp).
void loop(int listener) {
    std::vector<Conn> conns;
    std::vector<pollfd> p;
    char buf[16384];
    for (;;) {
        p.assign(1, pollfd{listener, POLLIN, 0});
        for (const Conn& c : conns) {
            p.push_back({c.down, POLLIN, 0});
            p.push_back({c.up, POLLIN, 0}); // (-1 before it's open: poll skips it)
        }
        if (poll(p.data(), p.size(), -1) < 0 || (p[0].revents & (POLLERR | POLLNVAL))) break;
        for (size_t i = 0; i < conns.size(); ++i) {
            Conn& c = conns[i];
            for (int side = 0; side < 2 && !c.dead; ++side) {
                if (!(p[1 + 2 * i + side].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) continue;
                const int from = side ? c.up : c.down;
                const ssize_t n = recv(from, buf, sizeof buf, 0);
                if (n <= 0) c.dead = true;
                else if (side) c.dead = !sendAll(c.down, buf, static_cast<size_t>(n));
                else c.dead = !fromCurl(c, buf, static_cast<size_t>(n));
            }
        }
        for (auto it = conns.begin(); it != conns.end();) {
            if (!it->dead) {
                ++it;
                continue;
            }
            close(it->down);
            if (it->up >= 0) close(it->up);
            it = conns.erase(it);
        }
        if (p[0].revents & POLLIN) {
            const int client = accept(listener, nullptr, nullptr);
            if (client < 0) break;
            conns.push_back(Conn{client, -1, 0, {}, false});
        }
    }
    for (const Conn& c : conns) {
        close(c.down);
        if (c.up >= 0) close(c.up);
    }
    close(listener); // sockets went away: the next request starts it again
    std::lock_guard<std::mutex> lk(g_mu);
    g_port = 0;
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
        runInBackground([fd] { loop(fd); });
    }
    return "http://127.0.0.1:" + std::to_string(g_port);
}

}  // namespace DpiTunnel
