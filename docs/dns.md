# What a burst of icon lookups reveals

If I open a banking site once, a DNS lookup for that bank is unsurprising. If my home IP suddenly asks for the domains of hundreds of unrelated services, including banks, airlines and old employers, the timing itself is useful information. An observer could group the queries and infer which accounts I might have saved. A lookup alone proves neither an account nor a stored password.

[Bitwarden's icon service](https://bitwarden.com/help/website-icons/) can generate that pattern when clients request icons and caches are cold. The number of lookups depends on the client, duplicate domains and caches. This is why I wanted encrypted DNS from the start.

## Check the last hop out of your network

A local resolver can be fast and still forward every cache miss to your ISP in plaintext. Check the gateway's upstream settings, including fallbacks. If it already uses encrypted DNS to a resolver you trust, you can skip the extra container.

[DNS over HTTPS](https://www.rfc-editor.org/rfc/rfc8484.html) encrypts queries between the resolver here and its upstream. The chosen provider sees the domains. An ISP can still observe traffic timing, destination IPs and sometimes TLS hostnames during icon downloads. Cloudflare and BunkerWeb can also see domain names in icon request paths. To avoid generating those requests, disable website icons on each client.

## Optional Compose override

Save this as `compose.dns.yaml` beside the main Compose file. Check for subnet conflicts and review the pinned resolver image first. The override adds a dedicated bridge while retaining both existing Bitwarden networks. This DNS setting applies to all Bitwarden container lookups.

```yaml
services:
  bitwarden-dns:
    image: ghcr.io/qdm12/dns:2.0.0-rc10
    container_name: bitwarden-dns
    networks:
      bitwarden_egress:
      bitwarden_dns:
        ipv4_address: 172.31.0.254
    environment:
      - UPSTREAM_TYPE=DoH
      - DOH_RESOLVERS=cloudflare,quad9
      - CACHE_TYPE=lru
      - CACHE_LRU_MAX_ENTRIES=20000
      - DNSSEC_VALIDATION=on
      - BLOCK_MALICIOUS=on
      - BLOCK_SURVEILLANCE=off
      - BLOCK_ADS=off
    restart: unless-stopped

  bitwarden:
    dns:
      - 172.31.0.254
    networks:
      # Merge with existing bitwarden_egress and bitwarden_backend entries.
      - bitwarden_dns
    depends_on:
      - bitwarden-dns

networks:
  bitwarden_dns:
    driver: bridge
    internal: true
    ipam:
      config:
        - subnet: 172.31.0.0/24
```

Validate with `docker compose -f docker-compose.yaml -f compose.dns.yaml config --quiet`. Use both files with `up -d` and subsequent Compose commands. Check that the resolver is healthy before testing icon loads.

On the gateway, inspect outbound DNS traffic during an uncached test with synthetic domains. Check both IPv4 and IPv6 for plaintext port 53 traffic, including when the upstream is unavailable. Avoid capturing or publishing actual vault domains. A successful icon load alone tells you nothing about upstream encryption.
