#include "probe_common.h"

int main(int argc, char **argv) {
    uint16_t port = 443;
    struct in_addr gateway = {0};
    int next = 3;
    if (argc >= 4 && strcmp(argv[next], "--transport") != 0 && !parse_port(argv[next++], &port)) {
        return 2;
    }
    bool transport = next < argc;
    if (argc < 3 || (transport && (argc != next + 2 || strcmp(argv[next], "--transport") != 0))) {
        fprintf(stderr, "usage: bind_probe IFACE ADDRESS [PORT] [--transport GATEWAY]\n");
        return 2;
    }
    if (transport && !parse_ipv4(argv[next + 1], &gateway, "GATEWAY")) {
        return 2;
    }
    struct endpoint ep;
    if (!endpoint_init(&ep, argv[1], argv[2], port)) {
        return 1;
    }
    int udp = bound_connect(&ep, SOCK_DGRAM);
    int tcp = bound_connect(&ep, SOCK_STREAM);
    struct route_entry tuple = transport_tuple(ep.remote.sin_addr, gateway, ep.index);
    struct route_counts counts;
    bool observed = inspect_routes(&tuple, ALL_ENTRIES, &counts);
    if (observed) {
        printf("dump_entries=%zu surviving=%zu\n", counts.entries, counts.surviving);
    }
    if (udp >= 0) {
        close(udp);
    }
    if (tcp >= 0) {
        close(tcp);
    }
    printf("V3 UDP %s\n", udp >= 0 ? "PASS" : "FAIL");
    printf("V3 TCP %s\n", tcp >= 0 ? "PASS" : "FAIL");
    bool connected = udp >= 0 && tcp >= 0;
    if (transport) {
        bool ok = observed && connected && counts.surviving == 1 && counts.exact == 1;
        printf("V3 ROUTE %s\n", ok ? "PASS" : "FAIL");
        return ok ? 0 : 1;
    }
    if (observed && (!connected || counts.entries == 0)) {
        puts("V3 FILTER NOT TESTED");
        return 1;
    }
    bool ok = observed && counts.surviving == 0;
    printf("V3 FILTER %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
