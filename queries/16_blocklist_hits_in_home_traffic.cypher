// 16 Which blocklists actually match home traffic
MATCH (d:Domain)-[:LISTED_ON]->(b:Blocklist)
RETURN b.slug, count(d) AS domains
ORDER BY domains DESC;
