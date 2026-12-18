# Cypher queries for the Engram graph

Ready-made queries for the Neo4j Browser. Each file is one query; its first
line (`// NN Title`) becomes the name of the saved query.

Import: Neo4j Browser → **Saved Cypher** (star icon, left bar) → drag the
`.cypher` files onto the panel, or open a file and press **Run**.

Graph model: `(:Domain)-[:RESOLVES_TO]->(:IP)`, `(:Domain)-[:CHECKED_BY]->(:Source)`,
`(:Domain)-[:LISTED_ON]->(:Blocklist)`. `Domain.malicious` / `score` come from the
Cyber Sentinel AI verdict; `seen_home` marks domains seen in the home DNS traffic.
Only domains seen at home are projected (not every blocklist entry).

| File | Shows |
|---|---|
| 01–05 | overview, AI-malicious domains, score |
| 06–09 | shared infrastructure, IP pivots, one-domain views (edit `example.com`) |
| 10 | CTI sources |
| 11–19 | blocklists: malware/phishing hits, AI vs list gaps, overlap |
