#include <Arduino.h>
#include <WiFi.h>

const char* routerSSID = "Airtel_anuj_4748";
const char* routerPassword = "Air@36475";

const char* apSSID = "EdgeIDS";
const char* apPassword = "edgeids123";

#include <esp_netif_net_stack.h>
#include <esp_timer.h>
#include <esp_wifi.h>
#include <esp_wifi_ap_get_sta_list.h>
#include <lwip/netif.h>
#include <lwip/pbuf.h>
#include <lwip/tcpip.h>
#include <ctype.h>
#include <atomic>
#include <Preferences.h>
#include <cJSON.h>
#include <esp_transport_ssl.h>
#include <esp_transport_tcp.h>
#include <esp_transport_ws.h>
#include <esp_crt_bundle.h>

struct Rule {
    uint8_t mac[6];
    uint32_t remote;  // Network byte order. Zero marks a free slot.
    int64_t expiresUs;
    uint32_t outboundDrops;
    uint32_t inboundDrops;
};

constexpr size_t capacity = 16;
Rule rules[capacity] = {};
portMUX_TYPE ruleLock = portMUX_INITIALIZER_UNLOCKED;
netif_input_fn originalInput;
netif_linkoutput_fn originalOutput;
bool gatewayReady = false;
bool apConfigured = false;

// Provision a WSS hostname (port 443) or local LAN IPv4 (ws:// on port 7000) once over USB.
Preferences backendConfig;
String backendHost, gatewayToken;
constexpr int tlsBackendPort = 443;
constexpr int localBackendPort = 7000;
int backendPort = tlsBackendPort;
bool backendUseTLS = true;
constexpr char gatewayPath[] = "/gateways/edgeids-01/ws";

struct PacketMeta {
    uint64_t seq, us;
    uint32_t src, dst;
    uint16_t size, sport, dport;
    uint8_t mac[6], proto, ttl, header, flags;
    bool outbound, dropped;
};

QueueHandle_t metadataQueue;
portMUX_TYPE captureLock = portMUX_INITIALIZER_UNLOCKED;
uint64_t nextSeq = 0, queueLoss = 0;
std::atomic<uint32_t> managementIP{0}, localAP{0}, localSTA{0};
Rule managed[capacity]{};
uint64_t totalDropped = 0;

uint16_t read16(const uint8_t *bytes) {
    return (uint16_t(bytes[0]) << 8) | bytes[1];
}

void capture(const pbuf *p, const uint8_t *eth, bool outbound, bool dropped, int64_t us) {
    if (!metadataQueue) return;
    PacketMeta m{};
    memcpy(&m.src, eth + 26, 4);
    memcpy(&m.dst, eth + 30, 4);
    uint32_t remote = outbound ? m.dst : m.src;
    if (!remote || remote == localAP.load() || remote == localSTA.load() ||
        eth[outbound ? 30 : 26] >= 224 || (eth[0] & 1)) return;
    m.header = (eth[14] & 15) * 4;
    m.size = read16(eth + 16);
    if (m.header < 20 || m.size < m.header) return;
    m.proto = eth[23];
    m.ttl = eth[22];
    m.us = us;
    m.dropped = dropped;
    m.outbound = outbound;
    memcpy(m.mac, eth + (outbound ? 6 : 0), 6);
    if ((read16(eth + 20) & 0x1fff) == 0 && (m.proto == 6 || m.proto == 17)) {
        uint8_t transport[14];
        unsigned need = m.proto == 6 ? 14 : 4;
        if (m.size >= m.header + need && pbuf_copy_partial(p, transport, need, ETH_PAD_SIZE + 14 + m.header) == need) {
            m.sport = read16(transport);
            m.dport = read16(transport+2);
            if (m.proto == 6) m.flags = transport[13];
        }
    }
    if (remote == managementIP.load() && (outbound ? m.dport : m.sport) == backendPort) return;
    portENTER_CRITICAL(&captureLock);
    m.seq = ++nextSeq;
    if (!xQueueSend(metadataQueue, &m, 0)) ++queueLoss;
    portEXIT_CRITICAL(&captureLock);
}

bool expired(const Rule &rule, int64_t now) {
    return rule.expiresUs && now >= rule.expiresUs;
}

bool shouldDrop(const pbuf *packet, bool fromClient) {
    // SoftAP RX and TX carry Ethernet frames. On TX the destination MAC is
    // already resolved, so rule ownership survives DHCP address reuse.
    uint8_t header[34];
    if (pbuf_copy_partial(packet, header, sizeof(header), ETH_PAD_SIZE) != sizeof(header)
            || header[12] != 0x08 || header[13] != 0 || header[14] >> 4 != 4) {
        return false;
    }
    const uint8_t *client = header + (fromClient ? 6 : 0);
    uint32_t remote;
    memcpy(&remote, header + (fromClient ? 30 : 26), sizeof(remote));
    const int64_t now = esp_timer_get_time();
    bool drop = false;
    portENTER_CRITICAL(&ruleLock);
    for (Rule *table : {rules, managed}) {
      for (size_t i = 0; i < capacity; ++i) {
        auto &rule = table[i];
        if (rule.remote == remote && remote && !expired(rule, now)
                && memcmp(rule.mac, client, 6) == 0) {
            if (fromClient) ++rule.outboundDrops;
            else ++rule.inboundDrops;
            drop = true;
            break;
        }
    }
      }
    if (drop) ++totalDropped;
    portEXIT_CRITICAL(&ruleLock);
    capture(packet, header, fromClient, drop, now);
    return drop;
}

err_t receiveFromClient(pbuf *packet, netif *iface) {
    if (!shouldDrop(packet, true)) return originalInput(packet, iface);
    pbuf_free(packet);  // RX consumes ownership on ERR_OK.
    return ERR_OK;
}

err_t transmitToClient(netif *iface, pbuf *packet) {
    if (shouldDrop(packet, false)) return ERR_OK;  // TX ownership stays with lwIP.
    return originalOutput(iface, packet);
}

void verifyForwarding(void *context) {
    auto iface = static_cast<netif *>(esp_netif_get_netif_impl(WiFi.AP.netif()));
    if (!iface || !netif_is_up(iface) || !iface->napt || !iface->input || !iface->linkoutput) return;
    if (iface->input != receiveFromClient) {
        originalInput = iface->input;
        iface->input = receiveFromClient;
    }
    if (iface->linkoutput != transmitToClient) {
        originalOutput = iface->linkoutput;
        iface->linkoutput = transmitToClient;
    }
    *static_cast<bool *>(context) = true;
}

bool forwardingActive() {
    bool active = false;
    return tcpip_callback_wait(verifyForwarding, &active) == ERR_OK && active;
}

bool ensureForwarding() {
    if (forwardingActive()) return true;
    const esp_err_t result = esp_netif_napt_enable(WiFi.AP.netif());
    if (result == ESP_OK && forwardingActive()) return true;
    Serial.printf("Waiting for AP NAPT: enable=%s, forwarding inactive\n", esp_err_to_name(result));
    return false;
}

bool startGateway() {
    const uint32_t sta = WiFi.localIP(), mask = WiFi.subnetMask();
    const IPAddress dns = WiFi.dnsIP();
    if (!sta || !mask || !uint32_t(dns)) return false;
    IPAddress subnet(255, 255, 255, 0);
    const IPAddress candidates[] = {IPAddress(192,168,4,1), IPAddress(172,22,4,1), IPAddress(10,42,4,1)};
    for (const IPAddress &ap : candidates) {
        uint32_t commonMask = mask & uint32_t(subnet);
        if ((sta & commonMask) == (uint32_t(ap) & commonMask)) continue;
        if (!WiFi.softAPConfig(ap, ap, subnet, IPAddress(ap[0],ap[1],ap[2],10), dns)
                || !WiFi.softAP(apSSID, apPassword, WiFi.channel())) return false;
        localAP.store(uint32_t(ap));
        localSTA.store(sta);
        if (!WiFi.STA.setDefault()) return false;
        Serial.printf("AP configured: AP %s, upstream %s, DHCP DNS %s\n",
            ap.toString().c_str(), WiFi.localIP().toString().c_str(), dns.toString().c_str());
        return true;
    }
    return false;
}

void printMac(const uint8_t *mac) {
    Serial.printf("%02X:%02X:%02X:%02X:%02X:%02X", mac[0],mac[1],mac[2],mac[3],mac[4],mac[5]);
}

void listClients() {
    wifi_sta_list_t stations{};
    wifi_sta_mac_ip_list_t clients{};
    if (esp_wifi_ap_get_sta_list(&stations) != ESP_OK
            || esp_wifi_ap_get_sta_list_with_ip(&stations, &clients) != ESP_OK) {
        Serial.println("Client list unavailable");
        return;
    }
    Serial.printf("Connected clients: %d\n", clients.num);
    for (int i = 0; i < clients.num; ++i) {
        printMac(clients.sta[i].mac);
        Serial.printf("  %s\n", IPAddress(clients.sta[i].ip.addr).toString().c_str());
    }
}

bool parseMac(const char *s, uint8_t *mac) {
    if (strlen(s) != 17) return false;
    for (unsigned i = 0; i < 6; ++i) {
        const char *pair = s + 3*i;
        if (!isxdigit(pair[0]) || !isxdigit(pair[1]) || (i < 5 && pair[2] != ':')) return false;
        char digits[] = {pair[0], pair[1], 0};
        mac[i] = strtoul(digits, nullptr, 16);
    }
    return true;
}

void showRules() {
    Rule snapshot[capacity*2];
    portENTER_CRITICAL(&ruleLock);
    memcpy(snapshot, rules, sizeof(rules));
    memcpy(snapshot+capacity, managed, sizeof(managed));
    portEXIT_CRITICAL(&ruleLock);
    unsigned active = 0;
    int64_t now = esp_timer_get_time();
    for (const auto &r : snapshot) {
        if (!r.remote || expired(r, now)) continue;
        ++active;
        printMac(r.mac);
        Serial.printf("  %s  outbound_drops=%lu inbound_drops=%lu",
            IPAddress(r.remote).toString().c_str(), (unsigned long)r.outboundDrops, (unsigned long)r.inboundDrops);
        if (r.expiresUs) Serial.printf(" ttl=%llds", (r.expiresUs-now+999999)/1000000);
        Serial.println();
    }
    Serial.printf("Active rules: %u\n", active);
}

struct RouteState {
    bool staDefault;
    bool apNapt;
};

void readRouteState(void *context) {
    auto &state = *static_cast<RouteState *>(context);
    auto *ap = static_cast<netif *>(esp_netif_get_netif_impl(WiFi.AP.netif()));
    auto *sta = static_cast<netif *>(esp_netif_get_netif_impl(WiFi.STA.netif()));
    state.staDefault = sta && netif_default == sta;
    state.apNapt = ap && ap->napt;
}

void probeUplink() {
    if (!apConfigured || WiFi.status() != WL_CONNECTED) {
        Serial.println("Wait for AP configuration and upstream Wi-Fi");
        return;
    }
    RouteState state{};
    if (tcpip_callback_wait(readRouteState, &state) == ERR_OK) {
        Serial.printf("STA default=%s AP NAPT=%s router=%s DNS=%s\n",
            state.staDefault ? "yes" : "no", state.apNapt ? "on" : "off",
            WiFi.gatewayIP().toString().c_str(), WiFi.dnsIP().toString().c_str());
    }
    WiFiClient client;
    bool connected = client.connect(IPAddress(1, 1, 1, 1), 80, 5000) == 1;
    Serial.printf("ESP32 -> 1.1.1.1:80 TCP %s\n", connected ? "connected" : "failed");
    client.stop();
}

bool protectedIP(uint32_t ip) {
    return !ip || ip == managementIP.load() || ip == localSTA.load() ||
           ip == localAP.load() || ip == uint32_t(WiFi.gatewayIP()) || ip == uint32_t(WiFi.dnsIP());
}

bool installSnapshot(cJSON *items) {
    if (!cJSON_IsArray(items) || cJSON_GetArraySize(items) > capacity) return false;
    Rule incoming[capacity]{};
    size_t count = 0;
    const int64_t now = esp_timer_get_time();
    for (auto *item = items->child; item; item = item->next) {
        const char *mac = cJSON_GetStringValue(cJSON_GetObjectItem(item, "client_mac"));
        const char *addr = cJSON_GetStringValue(cJSON_GetObjectItem(item, "remote_ip"));
        auto *ttl = cJSON_GetObjectItem(item, "remaining_ms");
        Rule &r = incoming[count++];
        IPAddress ip;
        if (!mac || !addr || !parseMac(mac, r.mac) || !ip.fromString(addr) ||
            ip.type() != IPv4 || ip[0] >= 224 || protectedIP(uint32_t(ip))) return false;
        r.remote = uint32_t(ip);
        if (!cJSON_IsNull(ttl)) {
            if (!cJSON_IsNumber(ttl) || ttl->valuedouble < 1 || ttl->valuedouble > 604800000) return false;
            r.expiresUs = now + int64_t(ttl->valuedouble) * 1000;
        }
    }
    portENTER_CRITICAL(&ruleLock);
    for (size_t i = 0; i < count; ++i) {
        for (const auto &old : managed) {
            if (old.remote == incoming[i].remote && !expired(old, now) &&
                !memcmp(old.mac, incoming[i].mac, 6)) {
                incoming[i].outboundDrops = old.outboundDrops;
                incoming[i].inboundDrops = old.inboundDrops;
                break;
            }
        }
    }
    memcpy(managed, incoming, sizeof(managed));
    portEXIT_CRITICAL(&ruleLock);
    return true;
}

bool sendText(esp_transport_handle_t ws, const char *body, size_t size) {
    auto opcode = static_cast<ws_transport_opcodes_t>(WS_TRANSPORT_OPCODES_FIN | WS_TRANSPORT_OPCODES_TEXT);
    return esp_transport_ws_send_raw(ws, opcode, body, size, 2000) == int(size);
}

bool receiveRules(esp_transport_handle_t ws) {
    static char message[4096];
    int n = esp_transport_read(ws, message, sizeof(message)-1, 1500);
    if (n < 0) return false;
    if (!n) return esp_transport_ws_get_read_opcode(ws) != WS_TRANSPORT_OPCODES_CLOSE;
    int total = esp_transport_ws_get_read_payload_len(ws);
    if (total < n || total >= int(sizeof(message)) || !esp_transport_ws_get_fin_flag(ws)
        || esp_transport_ws_get_read_opcode(ws) != WS_TRANSPORT_OPCODES_TEXT) return false;
    while (n < total) {
        int more = esp_transport_read(ws, message+n, total-n, 1500);
        if (more <= 0) return false;
        n += more;
    }
    message[n] = 0;
    cJSON *root = cJSON_Parse(message);
    const char *type = cJSON_GetStringValue(cJSON_GetObjectItem(root, "type"));
    auto *version = cJSON_GetObjectItem(root, "version");
    if (!type || strcmp(type,"SYNC_RULES") || !cJSON_IsNumber(version)) {
        cJSON_Delete(root);
        return false;
    }
    bool ok = installSnapshot(cJSON_GetObjectItem(root, "rules"));
    char ack[100];
    snprintf(ack, sizeof(ack), "{\"type\":\"%s\",\"version\":%.0f}",
        ok ? "RULES_APPLIED" : "RULES_REJECTED", version->valuedouble);
    cJSON_Delete(root);
    Serial.printf("Backend %s\n", ack);
    return sendText(ws, ack, strlen(ack));
}

bool sendBatch(esp_transport_handle_t ws) {
    static char body[4096];
    PacketMeta m;
    size_t used = 0;
    unsigned count = 0;
    while (count < 12 && xQueueReceive(metadataQueue, &m, 0)) {
        if (!count) used = snprintf(body, sizeof(body), "{\"type\":\"TELEMETRY\",\"samples\":[");
        int n = snprintf(body+used, sizeof(body)-used,
            "%s{\"seq\":%llu,\"us\":%llu,\"mac\":\"%02X:%02X:%02X:%02X:%02X:%02X\","
            "\"direction\":\"%s\",\"src\":\"%s\",\"dst\":\"%s\",\"sport\":%u,\"dport\":%u,"
            "\"proto\":%u,\"ttl\":%u,\"size\":%u,\"header\":%u,\"flags\":%u,\"dropped\":%s}",
            count ? "," : "", m.seq, m.us, m.mac[0],m.mac[1],m.mac[2],m.mac[3],m.mac[4],m.mac[5],
            m.outbound ? "out" : "in", IPAddress(m.src).toString().c_str(), IPAddress(m.dst).toString().c_str(),
            m.sport,m.dport,m.proto,m.ttl,m.size,m.header,m.flags,m.dropped ? "true" : "false");
        if (n < 0 || size_t(n) >= sizeof(body)-used) return false;
        used += n;
        ++count;
    }
    if (!count) return true;
    portENTER_CRITICAL(&captureLock);
    uint64_t lost = queueLoss;
    portEXIT_CRITICAL(&captureLock);
    int n = snprintf(body+used, sizeof(body)-used, "],\"lost\":%llu,\"now_us\":%lld}", lost, esp_timer_get_time());
    return n > 0 && size_t(n) < sizeof(body)-used && sendText(ws, body, used+n);
}

// Association and enforcement state come from the gateway even when clients are idle.
bool sendGatewayReport(esp_transport_handle_t ws) {
    wifi_sta_list_t stations{};
    wifi_sta_mac_ip_list_t clients{};
    if (esp_wifi_ap_get_sta_list(&stations) != ESP_OK ||
        esp_wifi_ap_get_sta_list_with_ip(&stations, &clients) != ESP_OK) return true;
    Rule snapshot[capacity * 2];
    portENTER_CRITICAL(&ruleLock);
    memcpy(snapshot, rules, sizeof(rules));
    memcpy(snapshot + capacity, managed, sizeof(managed));
    uint64_t drops = totalDropped;
    portEXIT_CRITICAL(&ruleLock);
    String body;
    if (!body.reserve(6000)) return false;
    char row[180];
    snprintf(row, sizeof(row), "{\"type\":\"REPORT\",\"drops\":%llu,\"clients\":[", drops);
    body += row;
    for (int i = 0; i < clients.num; ++i) {
        auto *m = clients.sta[i].mac;
        snprintf(row, sizeof(row), "%s{\"mac\":\"%02X:%02X:%02X:%02X:%02X:%02X\",\"ip\":\"%s\"}",
            i ? "," : "", m[0],m[1],m[2],m[3],m[4],m[5], IPAddress(clients.sta[i].ip.addr).toString().c_str());
        body += row;
    }
    body += "],\"rules\":[";
    bool first = true;
    int64_t now = esp_timer_get_time();
    for (size_t i = 0; i < capacity * 2; ++i) {
        const Rule &r = snapshot[i];
        if (!r.remote || expired(r, now)) continue;
        const auto *m = r.mac;
        snprintf(row, sizeof(row), "%s{\"mac\":\"%02X:%02X:%02X:%02X:%02X:%02X\",\"ip\":\"%s\",\"local\":%s,\"outbound\":%lu,\"inbound\":%lu,\"ttl_ms\":%lld}",
            first ? "" : ",", m[0],m[1],m[2],m[3],m[4],m[5], IPAddress(r.remote).toString().c_str(),
            i < capacity ? "true" : "false", (unsigned long)r.outboundDrops, (unsigned long)r.inboundDrops,
            r.expiresUs ? (r.expiresUs - now)/1000 : -1LL);
        body += row;
        first = false;
    }
    body += "]}";
    return sendText(ws, body.c_str(), body.length());
}

void backendTask(void *) {
    const uint32_t boot = esp_random();
    if (backendUseTLS) configTime(0, 0, "pool.ntp.org", "time.google.com");
    for (;;) {
        IPAddress peer;
        bool resolved = backendUseTLS
            ? (WiFi.hostByName(backendHost.c_str(), peer) == 1)
            : (peer.fromString(backendHost) && peer.type() == IPv4);
        if (!WiFi.isConnected() || !localAP.load() ||
            (backendUseTLS && time(nullptr) < 1700000000) ||
            !resolved) {
            vTaskDelay(pdMS_TO_TICKS(3000));
            continue;
        }
        managementIP.store(uint32_t(peer));
        auto transport = backendUseTLS ? esp_transport_ssl_init() : esp_transport_tcp_init();
        auto ws = transport ? esp_transport_ws_init(transport) : nullptr;
        if (ws) {
            if (backendUseTLS) esp_transport_ssl_crt_bundle_attach(transport, esp_crt_bundle_attach);
            esp_transport_ws_set_path(ws, gatewayPath);
            String auth = String("Bearer ") + gatewayToken;
            if (esp_transport_ws_set_auth(ws, auth.c_str()) == ESP_OK &&
                esp_transport_connect(ws, backendHost.c_str(), backendPort, 5000) == 0) {
                char hello[300];
                snprintf(hello, sizeof(hello), "{\"type\":\"HELLO\",\"boot\":\"%08lx\","
                    "\"protected\":[\"%s\",\"%s\",\"%s\",\"%s\",\"%s\"]}",
                    (unsigned long)boot, peer.toString().c_str(), WiFi.softAPIP().toString().c_str(),
                    WiFi.localIP().toString().c_str(), WiFi.gatewayIP().toString().c_str(), WiFi.dnsIP().toString().c_str());
                bool alive = sendText(ws, hello, strlen(hello));
                if (alive) {
                    Serial.printf("Backend connected (%s://%s:%d)\n",
                        backendUseTLS ? "wss" : "ws", backendHost.c_str(), backendPort);
                }
                uint32_t reportAt = millis() - 3000;
                while (alive && WiFi.isConnected()) {
                    int pending = esp_transport_poll_read(ws, 25);
                    alive = pending >= 0 && (!pending || receiveRules(ws)) && sendBatch(ws);
                    if (alive && millis() - reportAt >= 3000) {
                        reportAt = millis();
                        alive = sendGatewayReport(ws);
                    }
                    vTaskDelay(1);
                }
            }
            Serial.printf("Backend reconnecting; WebSocket handshake=%d\n", esp_transport_ws_get_upgrade_request_status(ws));
            esp_transport_close(ws);
            esp_transport_destroy(ws);
        }
        if (transport) esp_transport_destroy(transport);
        vTaskDelay(pdMS_TO_TICKS(3000));
    }
}

const char *help = "clients | rules | block MAC IPv4 [seconds] | unblock MAC IPv4 | status | uplink";

void command(char *line) {
    char *args[5]{}, *state = nullptr;
    size_t n = 0;
    for (char *s = strtok_r(line, " \t", &state); s && n < 5; s = strtok_r(nullptr, " \t", &state)) args[n++] = s;
    if (!n) return;
    if (n == 3 && !strcmp(args[0], "pair")) {
        String host(args[1]), token(args[2]);
        if (host.length() > 150 || host.length() < 1 ||
            strspn(args[1], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") != host.length() ||
             token.length() > 96 || strpbrk(args[2], "\r\n")) {
            Serial.println("Usage: pair TLS-hostname token(24..96 characters)");
            return;
        }
        String config = host + " " + token;
        if (backendConfig.putString("endpoint", config) != config.length()) {
            Serial.println("Failed to store pairing");
            return;
        }
        Serial.println("Pairing saved; rebooting");
        Serial.flush();
        ESP.restart();
        return;
    }
    if (n == 1 && !strcmp(args[0],"uplink")) return probeUplink();
    if (n == 1 && !strcmp(args[0],"clients")) return listClients();
    if (n == 1 && !strcmp(args[0],"rules")) return showRules();
    if (n == 1 && !strcmp(args[0],"status")) {
        Serial.printf("gateway=%s upstream=%s clients=%u free_heap=%lu\n",
            gatewayReady ? "ready" : "waiting", WiFi.localIP().toString().c_str(), WiFi.softAPgetStationNum(), static_cast<unsigned long>(ESP.getFreeHeap()));
        return;
    }
    bool add = !strcmp(args[0],"block");
    if (!(add && (n == 3 || n == 4)) && !(!strcmp(args[0],"unblock") && n == 3)) {
        Serial.println(help);
        return;
    }
    uint8_t mac[6];
    IPAddress ip;
    if (!parseMac(args[1], mac) || !ip.fromString(args[2]) || ip.type() != IPv4 || !uint32_t(ip)) {
        Serial.println("Invalid MAC or IPv4 address");
        return;
    }
    if (add && (!gatewayReady || ip == WiFi.softAPIP() || ip == WiFi.localIP() || ip[0] >= 224)) {
        Serial.println("Select a remote unicast IP after gateway startup");
        return;
    }
    int64_t ttl = 0;
    if (n == 4) {
        char *end;
        long sec = strtol(args[3], &end, 10);
        if (*end || sec < 1 || sec > 604800) {
            Serial.println("TTL must be 1..604800 seconds");
            return;
        }
        ttl = int64_t(sec) * 1000000;
    }
    uint16_t aid;
    if (add && esp_wifi_ap_get_sta_aid(mac, &aid) != ESP_OK) {
        Serial.println("Client is not associated; run clients");
        return;
    }
    int64_t now = esp_timer_get_time();
    const char *result;
    portENTER_CRITICAL(&ruleLock);
    Rule *match = nullptr, *unused = nullptr;
    for (auto &r : rules) {
        if (expired(r, now)) r = {};
        if (!r.remote && !unused) unused = &r;
        if (r.remote == uint32_t(ip) && memcmp(r.mac, mac, 6) == 0) match = &r;
    }
    if (add && (match || unused)) {
        Rule *r = match ? match : unused;
        memcpy(r->mac, mac, 6);
        r->remote = uint32_t(ip);
        r->expiresUs = ttl ? now + ttl : 0;
        result = "Block applied";
    } else if (!add && match) {
        *match = {};
        result = "Block removed";
    } else result = add ? "Rule table full" : "No active matching rule";
    portEXIT_CRITICAL(&ruleLock);
    Serial.println(result);
}

void setup() {
    Serial.begin(115200);
    Serial.printf("\nEdgeIDS: %s rev %u, Arduino %s, IDF %s\n", ESP.getChipModel(),
        ESP.getChipRevision(), ESP_ARDUINO_VERSION_STR, ESP.getSdkVersion());
    WiFi.persistent(false);
    WiFi.mode(WIFI_STA);
    WiFi.setAutoReconnect(true);
    WiFi.begin(routerSSID, routerPassword);
    backendConfig.begin("edgeids", false);
    String config = backendConfig.getString("endpoint", "");
    int separator = config.indexOf(' ');
    if (separator > 0) {
        backendHost = config.substring(0, separator);
        gatewayToken = config.substring(separator + 1);
        IPAddress parsed;
        if (parsed.fromString(backendHost) && parsed.type() == IPv4) {
            backendUseTLS = false;
            backendPort = localBackendPort;
        }
        metadataQueue = xQueueCreate(96, sizeof(PacketMeta));
        if (!metadataQueue || xTaskCreate(backendTask, "gateway-ws", 12288, nullptr, 1, nullptr) != pdPASS)
            Serial.println("Backend task allocation failed");
    } else Serial.println("Backend offline: pair TLS-hostname gateway-token via serial");
    Serial.println(help);
}

void loop() {
    static uint32_t lastAttempt = 0;
    static bool seenUp = false;
    bool up = WiFi.status() == WL_CONNECTED && uint32_t(WiFi.localIP());
    if (!up && seenUp) {
        gatewayReady = false;
        apConfigured = false;
        WiFi.AP.enableNAPT(false);
        Serial.println("Uplink lost");
    }
    if (!apConfigured && ((!seenUp && up) || millis() - lastAttempt >= 10000)) {
        lastAttempt = millis();
        if (up) {
            apConfigured = startGateway();
            if (!apConfigured) Serial.println("Gateway setup failed; retrying");
        } else {
            Serial.println("Waiting for upstream Wi-Fi");
            WiFi.reconnect();
        }
    }
    // The AP netif may restart after configuration. Recheck the live flag and
    // restore NAPT and the filter hooks without restarting DHCP or the radio.
    static uint32_t lastCheck = 0;
    if (up && apConfigured && (!seenUp || millis() - lastCheck >= 1000)) {
        lastCheck = millis();
        bool active = ensureForwarding();
        if (active && !gatewayReady) Serial.println("Gateway ready: AP NAPT verified");
        gatewayReady = active;
    }
    seenUp = up;
    static char line[272];
    static size_t used = 0;
    static bool overflow = false;
    while (Serial.available()) {
        int c = Serial.read();
        if (c == '\r' || c == '\n') {
            line[used] = 0;
            if (overflow) Serial.println("Command too long");
            else command(line);
            used = 0;
            overflow = false;
        } else if (used < sizeof(line)-1) line[used++] = char(c);
        else overflow = true;
    }
    delay(5);
}
