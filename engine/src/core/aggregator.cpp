#include "netscope/aggregator.hpp"

#include <algorithm>
#include <charconv>
#include <vector>

namespace netscope {
namespace {

using nlohmann::json;

template <typename Map>
json top_names(const Map& table, std::size_t limit) {
    std::vector<std::pair<std::string, std::uint64_t>> items(table.begin(), table.end());
    const std::size_t n = std::min(limit, items.size());
    std::partial_sort(items.begin(), items.begin() + static_cast<std::ptrdiff_t>(n), items.end(),
                      [](const auto& a, const auto& b) { return a.second != b.second ? a.second > b.second : a.first < b.first; });
    json out = json::array();
    for (std::size_t i = 0; i < n; ++i) out.push_back({{"name", items[i].first}, {"count", items[i].second}});
    return out;
}

void insert_bounded(auto& set, const auto& value, std::size_t cap) {
    if (set.size() < cap) set.insert(value);
}

}  // namespace

std::size_t Aggregator::ConversationHash::operator()(const ConversationKey& k) const noexcept {
    const IpAddressHash h;
    std::size_t seed = h(k.client);
    seed ^= h(k.server) + 0x9E3779B97F4A7C15ULL + (seed << 6) + (seed >> 2);
    seed ^= (static_cast<std::size_t>(k.proto) << 16 | k.port) + 0x9E3779B97F4A7C15ULL + (seed << 6) + (seed >> 2);
    return seed;
}

Aggregator::Endpoint* Aggregator::endpoint(const IpAddress& ip) {
    auto it = endpoints_.find(ip);
    if (it != endpoints_.end()) return &it->second;
    if (endpoints_.size() >= limits_.max_tracked) {
        ++untracked_endpoints_;
        return nullptr;
    }
    return &endpoints_[ip];
}

void Aggregator::count_name(std::unordered_map<std::string, std::uint64_t>& table, const std::string& name) {
    if (name.empty()) return;
    auto it = table.find(name);
    if (it != table.end()) {
        ++it->second;
    } else if (table.size() < limits_.max_tracked) {
        table.emplace(name, 1);
    }
}

void Aggregator::add(const ParsedPacket& p) {
    ++packets_;
    bytes_ += p.wire_len;
    if (p.truncated) ++truncated_;
    if (!p.malformed_layer.empty()) ++malformed_[std::string(p.malformed_layer)];

    auto& proto = protocols_[std::string(p.top_protocol())];
    ++proto.packets;
    proto.bytes += p.wire_len;

    const std::string_view transport = !p.transport.empty() ? p.transport : p.network;
    auto& tr = transports_[std::string(transport.empty() ? std::string_view("Unknown") : transport)];
    ++tr.packets;
    tr.bytes += p.wire_len;

    if (p.has_ip) {
        const bool syn_only = p.transport == "TCP" && (p.tcp_flags & tcp_flag::kSyn) != 0 &&
                              (p.tcp_flags & tcp_flag::kAck) == 0;
        const bool echo_request = (p.transport == "ICMP" && p.icmp_type == 8) ||
                                  (p.transport == "ICMPv6" && p.icmp_type == 128);
        if (Endpoint* src = endpoint(p.src_ip)) {
            src->bytes_out += p.wire_len;
            ++src->packets_out;
            if (p.has_link_mac && !src->has_mac && !p.src_mac.is_multicast()) {
                src->has_mac = true;
                src->mac = p.src_mac;
            }
            if (syn_only) {
                ++src->syn_out;
                insert_bounded(src->syn_ports, p.dst_port, limits_.max_set);
                insert_bounded(src->probe_hosts, p.dst_ip, limits_.max_set);
            }
            if (echo_request) insert_bounded(src->probe_hosts, p.dst_ip, limits_.max_set);
        }
        if (Endpoint* dst = endpoint(p.dst_ip)) {
            dst->bytes_in += p.wire_len;
            ++dst->packets_in;
        }

        // Conversations are keyed client -> server, the server being the side
        // with the lower (service) port, so both directions add up.
        ConversationKey key;
        key.proto = p.ip_proto;
        if (p.has_ports && p.src_port < p.dst_port) {
            key.client = p.dst_ip;
            key.server = p.src_ip;
            key.port = p.src_port;
        } else {
            key.client = p.src_ip;
            key.server = p.dst_ip;
            key.port = p.has_ports ? p.dst_port : 0;
        }
        auto it = conversations_.find(key);
        if (it == conversations_.end() && conversations_.size() < limits_.max_tracked) {
            it = conversations_.emplace(key, Counter{}).first;
        }
        if (it != conversations_.end()) {
            ++it->second.packets;
            it->second.bytes += p.wire_len;
        }

        // Passive discovery: a unicast MAC sending from a local-scope address
        // is a host on the monitored link.
        if (p.has_link_mac && p.src_ip.is_local_scope() && !p.src_ip.is_unspecified() &&
            !p.src_mac.is_multicast() && !p.src_mac.is_zero()) {
            const NeighborKey nk{p.src_mac, p.src_ip};
            auto nit = neighbors_.find(nk);
            if (nit == neighbors_.end() && neighbors_.size() < limits_.max_tracked) {
                nit = neighbors_.emplace(nk, NeighborValue{{}, "ip", 0}).first;
            }
            if (nit != neighbors_.end()) ++nit->second.packets;
        }
    }

    if (p.arp && p.arp->op == 1 && p.arp->sender_ip.valid()) {
        if (Endpoint* src = endpoint(p.arp->sender_ip)) {
            insert_bounded(src->arp_targets, p.arp->target_ip, limits_.max_set);
            if (!src->has_mac) {
                src->has_mac = true;
                src->mac = p.arp->sender_mac;
            }
        }
    }

    if (p.neighbor) {
        const NeighborKey nk{p.neighbor->mac, p.neighbor->ip};
        auto nit = neighbors_.find(nk);
        if (nit == neighbors_.end() && neighbors_.size() < limits_.max_tracked) {
            nit = neighbors_.emplace(nk, NeighborValue{}).first;
        }
        if (nit != neighbors_.end()) {
            auto& v = nit->second;
            ++v.packets;
            v.source = std::string(p.neighbor->source);  // protocol evidence beats "ip"
            if (!p.neighbor->hostname.empty()) v.hostname = p.neighbor->hostname;
        }
    }

    if (p.dns) {
        if (p.dns->response) {
            ++dns_response_count_;
            if (p.dns->rcode == 3) ++dns_nxdomain_;
            for (const auto& a : p.dns->answers) {
                if (dns_answers_.size() >= limits_.max_tracked) break;
                ++dns_answers_[{a.name, a.address}];
            }
        } else {
            ++dns_query_count_;
            count_name(dns_queries_, p.dns->qname);
        }
    }
    if (p.tls) count_name(tls_sni_, p.tls->sni);
    if (p.http) count_name(http_hosts_, p.http->host);
}

void Aggregator::reset() {
    packets_ = bytes_ = truncated_ = untracked_endpoints_ = 0;
    protocols_.clear();
    transports_.clear();
    malformed_.clear();
    endpoints_.clear();
    conversations_.clear();
    neighbors_.clear();
    dns_queries_.clear();
    dns_answers_.clear();
    dns_query_count_ = dns_response_count_ = dns_nxdomain_ = 0;
    tls_sni_.clear();
    http_hosts_.clear();
}

json Aggregator::take_window(std::int64_t window_start_sec, double duration_sec) {
    json out;
    out["type"] = "stats";
    out["ts"] = window_start_sec;
    out["duration"] = duration_sec;
    out["packets"] = packets_;
    out["bytes"] = bytes_;
    out["truncated"] = truncated_;

    json protocols = json::object();
    for (const auto& [name, c] : protocols_) protocols[name] = {{"packets", c.packets}, {"bytes", c.bytes}};
    out["protocols"] = std::move(protocols);
    json transports = json::object();
    for (const auto& [name, c] : transports_) transports[name] = {{"packets", c.packets}, {"bytes", c.bytes}};
    out["transport"] = std::move(transports);
    json malformed = json::object();
    for (const auto& [layer, n] : malformed_) malformed[layer] = n;
    out["malformed"] = std::move(malformed);

    // Endpoints: top N by bytes, plus every endpoint with scanner-like
    // behaviour so the detection rules always see it.
    std::vector<std::pair<const IpAddress*, const Endpoint*>> eps;
    eps.reserve(endpoints_.size());
    for (const auto& [ip, e] : endpoints_) eps.emplace_back(&ip, &e);
    std::sort(eps.begin(), eps.end(), [](const auto& a, const auto& b) {
        const auto ta = a.second->bytes_in + a.second->bytes_out;
        const auto tb = b.second->bytes_in + b.second->bytes_out;
        return ta != tb ? ta > tb : *a.first < *b.first;
    });
    json endpoints = json::array();
    std::size_t listed = 0;
    for (const auto& [ip, e] : eps) {
        const bool probing = e->syn_ports.size() >= kAlwaysReportProbes || e->probe_hosts.size() >= kAlwaysReportProbes ||
                             e->arp_targets.size() >= kAlwaysReportProbes;
        if (listed >= limits_.top_endpoints && !probing) continue;
        ++listed;
        json j = {{"ip", ip->to_string()},
                  {"bytes_in", e->bytes_in},
                  {"bytes_out", e->bytes_out},
                  {"packets_in", e->packets_in},
                  {"packets_out", e->packets_out},
                  {"syn_out", e->syn_out},
                  {"syn_ports", e->syn_ports.size()},
                  {"probe_hosts", e->probe_hosts.size()},
                  {"arp_targets", e->arp_targets.size()}};
        j["mac"] = e->has_mac ? json(e->mac.to_string()) : json(nullptr);
        endpoints.push_back(std::move(j));
    }
    out["endpoints"] = std::move(endpoints);
    out["endpoints_total"] = endpoints_.size() + untracked_endpoints_;

    std::vector<std::pair<const ConversationKey*, const Counter*>> convs;
    convs.reserve(conversations_.size());
    for (const auto& [k, c] : conversations_) convs.emplace_back(&k, &c);
    const std::size_t nconv = std::min(limits_.top_conversations, convs.size());
    std::partial_sort(convs.begin(), convs.begin() + static_cast<std::ptrdiff_t>(nconv), convs.end(),
                      [](const auto& a, const auto& b) {
                          if (a.second->bytes != b.second->bytes) return a.second->bytes > b.second->bytes;
                          if (a.first->client != b.first->client) return a.first->client < b.first->client;
                          if (a.first->server != b.first->server) return a.first->server < b.first->server;
                          return a.first->port < b.first->port;
                      });
    json conversations = json::array();
    for (std::size_t i = 0; i < nconv; ++i) {
        const auto& k = *convs[i].first;
        const auto& c = *convs[i].second;
        conversations.push_back({{"client", k.client.to_string()},
                                 {"server", k.server.to_string()},
                                 {"proto", k.proto},
                                 {"port", k.port},
                                 {"packets", c.packets},
                                 {"bytes", c.bytes}});
    }
    out["conversations"] = std::move(conversations);

    json neighbors = json::array();
    for (const auto& [k, v] : neighbors_) {
        json n = {{"mac", k.mac.to_string()}, {"source", v.source}, {"packets", v.packets}};
        n["ip"] = k.ip.valid() && !k.ip.is_unspecified() ? json(k.ip.to_string()) : json(nullptr);
        n["hostname"] = v.hostname.empty() ? json(nullptr) : json(v.hostname);
        neighbors.push_back(std::move(n));
    }
    out["neighbors"] = std::move(neighbors);

    json answers = json::array();
    for (const auto& [k, n] : dns_answers_) {
        if (answers.size() >= limits_.top_names * 4) break;
        answers.push_back({{"name", k.first}, {"ip", k.second.to_string()}});
    }
    out["dns"] = {{"queries", dns_query_count_},
                  {"responses", dns_response_count_},
                  {"nxdomain", dns_nxdomain_},
                  {"top_queries", top_names(dns_queries_, limits_.top_names)},
                  {"answers", std::move(answers)}};
    out["tls_sni"] = top_names(tls_sni_, limits_.top_names);
    out["http_hosts"] = top_names(http_hosts_, limits_.top_names);

    reset();
    return out;
}

json packet_summary(const ParsedPacket& p) {
    json j;
    j["ts_us"] = p.ts_us;
    j["len"] = p.wire_len;
    j["caplen"] = p.cap_len;
    j["proto"] = std::string(p.top_protocol());
    j["network"] = std::string(p.network);
    j["transport"] = p.transport.empty() ? json(nullptr) : json(std::string(p.transport));
    j["app"] = p.application.empty() ? json(nullptr) : json(std::string(p.application));
    j["src_mac"] = p.has_link_mac ? json(p.src_mac.to_string()) : json(nullptr);
    j["dst_mac"] = p.has_link_mac && !p.dst_mac.is_zero() ? json(p.dst_mac.to_string()) : json(nullptr);
    if (p.has_ip) {
        j["src"] = p.src_ip.to_string();
        j["dst"] = p.dst_ip.to_string();
    } else if (p.arp) {
        j["src"] = p.arp->sender_ip.to_string();
        j["dst"] = p.arp->target_ip.to_string();
    } else {
        j["src"] = nullptr;
        j["dst"] = nullptr;
    }
    j["sport"] = p.has_ports ? json(p.src_port) : json(nullptr);
    j["dport"] = p.has_ports ? json(p.dst_port) : json(nullptr);
    j["ttl"] = p.has_ip ? json(p.ttl) : json(nullptr);
    j["flags"] = p.transport == "TCP" && p.has_ports ? json(tcp_flags_string(p.tcp_flags)) : json(nullptr);
    j["vlan"] = p.vlan ? json(*p.vlan) : json(nullptr);

    std::string name;
    if (p.tls && !p.tls->sni.empty()) name = p.tls->sni;
    else if (p.http && !p.http->host.empty()) name = p.http->host;
    else if (p.dns) name = p.dns->qname;
    else if (p.dhcp) name = p.dhcp->hostname;
    j["name"] = name.empty() ? json(nullptr) : json(name);
    j["info"] = describe(p);
    j["malformed"] = p.malformed_layer.empty() ? json(nullptr) : json(std::string(p.malformed_layer));
    j["truncated"] = p.truncated;
    return j;
}

namespace {

void append_json_string(std::string& out, std::string_view text) {
    static constexpr char kHex[] = "0123456789abcdef";
    out.push_back('"');
    for (const char ch : text) {
        const auto c = static_cast<unsigned char>(ch);
        if (c == '"' || c == '\\') {
            out.push_back('\\');
            out.push_back(ch);
        } else if (c < 0x20) {
            out.append("\\u00");
            out.push_back(kHex[c >> 4]);
            out.push_back(kHex[c & 0xF]);
        } else if (c >= 0x80) {
            out.append("\\ufffd");
        } else {
            out.push_back(ch);
        }
    }
    out.push_back('"');
}

template <typename T>
void append_number(std::string& out, T value) {
    char buf[24];
    const auto res = std::to_chars(buf, buf + sizeof(buf), value);
    out.append(buf, res.ptr);
}

class ObjectWriter {
  public:
    explicit ObjectWriter(std::string& out) : out_(out) { out_.push_back('{'); }
    ~ObjectWriter() { out_.push_back('}'); }
    ObjectWriter(const ObjectWriter&) = delete;
    ObjectWriter& operator=(const ObjectWriter&) = delete;

    void str(std::string_view key, std::string_view value) {
        this->key(key);
        append_json_string(out_, value);
    }
    void str_or_null(std::string_view key, std::string_view value) {
        if (value.empty()) null(key);
        else str(key, value);
    }
    template <typename T>
    void num(std::string_view key, T value) {
        this->key(key);
        append_number(out_, value);
    }
    void boolean(std::string_view key, bool value) {
        this->key(key);
        out_.append(value ? "true" : "false");
    }
    void null(std::string_view key) {
        this->key(key);
        out_.append("null");
    }

  private:
    void key(std::string_view k) {
        if (!first_) out_.push_back(',');
        first_ = false;
        out_.push_back('"');
        out_.append(k);
        out_.append("\":");
    }
    std::string& out_;
    bool first_ = true;
};

std::string_view summary_name(const ParsedPacket& p) {
    if (p.tls && !p.tls->sni.empty()) return p.tls->sni;
    if (p.http && !p.http->host.empty()) return p.http->host;
    if (p.dns) return p.dns->qname;
    if (p.dhcp) return p.dhcp->hostname;
    return {};
}

}  // namespace

void append_packet_summary_json(std::string& out, const ParsedPacket& p) {
    ObjectWriter w(out);
    w.num("ts_us", p.ts_us);
    w.num("len", p.wire_len);
    w.num("caplen", p.cap_len);
    w.str("proto", p.top_protocol());
    w.str("network", p.network);
    w.str_or_null("transport", p.transport);
    w.str_or_null("app", p.application);
    if (p.has_link_mac) w.str("src_mac", p.src_mac.to_string());
    else w.null("src_mac");
    if (p.has_link_mac && !p.dst_mac.is_zero()) w.str("dst_mac", p.dst_mac.to_string());
    else w.null("dst_mac");
    if (p.has_ip) {
        w.str("src", p.src_ip.to_string());
        w.str("dst", p.dst_ip.to_string());
    } else if (p.arp) {
        w.str("src", p.arp->sender_ip.to_string());
        w.str("dst", p.arp->target_ip.to_string());
    } else {
        w.null("src");
        w.null("dst");
    }
    if (p.has_ports) {
        w.num("sport", p.src_port);
        w.num("dport", p.dst_port);
    } else {
        w.null("sport");
        w.null("dport");
    }
    if (p.has_ip) w.num("ttl", static_cast<unsigned>(p.ttl));
    else w.null("ttl");
    if (p.transport == "TCP" && p.has_ports) w.str("flags", tcp_flags_string(p.tcp_flags));
    else w.null("flags");
    if (p.vlan) w.num("vlan", static_cast<unsigned>(*p.vlan));
    else w.null("vlan");
    w.str_or_null("name", summary_name(p));
    w.str("info", describe(p));
    w.str_or_null("malformed", p.malformed_layer);
    w.boolean("truncated", p.truncated);
}

std::string to_ndjson(const json& event) {
    return event.dump(-1, ' ', false, json::error_handler_t::replace);
}

}  // namespace netscope
