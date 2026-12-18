// 15 Domains on 4+ blocklists (strongest consensus)
MATCH (d:Domain)-[:LISTED_ON]->(b:Blocklist)
WITH d, collect(b.slug) AS lists
WHERE size(lists) >= 4
RETURN d.name, size(lists) AS n, lists
ORDER BY n DESC
LIMIT 30;
