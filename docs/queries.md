# Cypher Queries

Ready-made queries for the Neo4j Browser, kept in [`queries/`](https://github.com/lukaszFD/sentinel-engram/tree/main/queries).
Each file holds one query; its first line (`// NN Title`) becomes the name of the saved query.

**Import:** in the Neo4j Browser open **Saved Cypher** (star icon) and drag the `.cypher` files onto the panel.

Queries returning nodes and relationships are best viewed in the **Graph** tab; the others in **Table**. Always keep a
`LIMIT` on graph queries — a graph with thousands of nodes freezes the browser.

## 01 Overview: node counts by label

```cypher
--8<-- "queries/01_overview_node_counts.cypher"
```

## 02 AI-malicious domains seen at home (worst first)

```cypher
--8<-- "queries/02_ai_malicious_domains_seen_at_home.cypher"
```

## 03 AI-malicious domains with their IPs, sources and lists (Graph)

```cypher
--8<-- "queries/03_ai_malicious_domain_neighbourhood.cypher"
```

## 04 Domains with a high threat score (even if not flagged malicious)

```cypher
--8<-- "queries/04_high_score_domains.cypher"
```

## 05 Threat score distribution

```cypher
--8<-- "queries/05_score_distribution.cypher"
```

## 06 Shared infrastructure: IPs with many domains

```cypher
--8<-- "queries/06_shared_infrastructure_ips.cypher"
```

## 07 Domains sharing an IP with an AI-malicious domain (Graph)

```cypher
--8<-- "queries/07_ai_malicious_shared_ip_pivot.cypher"
```

## 08 Everything about one domain (edit the name)

```cypher
--8<-- "queries/08_domain_full_view.cypher"
```

## 09 Domains linked to one domain through a shared IP (edit the name)

```cypher
--8<-- "queries/09_domain_two_hop_via_ip.cypher"
```

## 10 CTI sources: domains checked and flagged malicious

```cypher
--8<-- "queries/10_cti_sources_hit_rate.cypher"
```

## 11 Home domains on malware / phishing blocklists

```cypher
--8<-- "queries/11_blocklist_malware_phishing_at_home.cypher"
```

## 12 Malware / phishing listed domains with lists and IPs (Graph)

```cypher
--8<-- "queries/12_blocklist_malware_phishing_graph.cypher"
```

## 13 Gap: on a malware / phishing list, but not flagged by the AI

```cypher
--8<-- "queries/13_listed_but_not_ai_malicious.cypher"
```

## 14 Gap: flagged by the AI, on no blocklist (possibly new threat)

```cypher
--8<-- "queries/14_ai_malicious_not_listed.cypher"
```

## 15 Domains on 4+ blocklists (strongest consensus)

```cypher
--8<-- "queries/15_domains_on_many_lists.cypher"
```

## 16 Which blocklists actually match home traffic

```cypher
--8<-- "queries/16_blocklist_hits_in_home_traffic.cypher"
```

## 17 Blocklist overlap: pairs of lists sharing domains

```cypher
--8<-- "queries/17_blocklist_overlap.cypher"
```

## 18 Unlisted domains sharing an IP with a malware / phishing listed domain (Graph)

```cypher
--8<-- "queries/18_blocklist_shared_ip_pivot.cypher"
```

## 19 Share of home domains on any blocklist

```cypher
--8<-- "queries/19_share_of_home_domains_listed.cypher"
```

